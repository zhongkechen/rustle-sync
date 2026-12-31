// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
use crate::folder::visible_name;

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::time::Duration;

    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

    use super::visible_name;

    const MAX_WATCHES: usize = 8192;

    pub(super) struct Watch {
        fd: OwnedFd,
        roots: BTreeSet<PathBuf>,
        paths: BTreeMap<PathBuf, i32>,
        rebuild: bool,
    }

    impl Watch {
        pub(super) fn new() -> Option<Self> {
            let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).ok()?;
            Some(Self {
                fd,
                roots: BTreeSet::new(),
                paths: BTreeMap::new(),
                rebuild: true,
            })
        }

        pub(super) fn refresh(&mut self, roots: BTreeSet<PathBuf>) {
            if !self.rebuild && roots == self.roots {
                return;
            }
            self.roots = roots;
            self.rebuild = false;
            let mut wanted = BTreeSet::new();
            let mut pending: Vec<_> = self.roots.iter().cloned().map(|path| (path, 0)).collect();
            while let Some((path, depth)) = pending.pop() {
                if wanted.len() >= MAX_WATCHES {
                    break;
                }
                if !path.symlink_metadata().is_ok_and(|item| item.is_dir())
                    || !wanted.insert(path.clone())
                {
                    continue;
                }
                if depth < 32 {
                    if depth == 0 {
                        wanted.insert(path.join(".sync"));
                    }
                    if let Ok(entries) = fs::read_dir(&path) {
                        pending.extend(
                            entries
                                .flatten()
                                .filter(|entry| {
                                    visible_name(entry.file_name().as_bytes())
                                        && entry.file_type().is_ok_and(|kind| kind.is_dir())
                                })
                                .map(|entry| (entry.path(), depth + 1))
                                .take(MAX_WATCHES.saturating_sub(pending.len())),
                        );
                    }
                }
            }
            self.paths.retain(|path, watch| {
                let keep = wanted.contains(path);
                if !keep {
                    let _ = inotify::remove_watch(&self.fd, *watch);
                }
                keep
            });
            let events = WatchFlags::MODIFY
                | WatchFlags::CLOSE_WRITE
                | WatchFlags::ATTRIB
                | WatchFlags::CREATE
                | WatchFlags::DELETE
                | WatchFlags::MOVED_FROM
                | WatchFlags::MOVED_TO
                | WatchFlags::MOVE_SELF
                | WatchFlags::DELETE_SELF
                | WatchFlags::DONT_FOLLOW
                | WatchFlags::ONLYDIR;
            for path in wanted {
                if !self.paths.contains_key(&path) {
                    if let Ok(id) = inotify::add_watch(&self.fd, &path, events) {
                        self.paths.insert(path, id);
                    }
                }
            }
        }

        pub(super) fn wait(&mut self, timeout: Duration) -> bool {
            let mut poll = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
            // poll borrows one initialized descriptor for the duration of the call.
            if unsafe { libc::poll(&mut poll, 1, millis) } <= 0 {
                return false;
            }
            let mut bytes = [MaybeUninit::uninit(); 8192];
            let mut reader = inotify::Reader::new(&self.fd, &mut bytes);
            let mut changed = false;
            for _ in 0..MAX_WATCHES {
                let Ok(event) = reader.next() else { break };
                let kind = event.events();
                if kind.contains(ReadFlags::IGNORED) {
                    self.paths.retain(|_, watch| *watch != event.wd());
                    self.rebuild = true;
                    continue;
                }
                let name = event.file_name().map(|name| name.to_bytes());
                if name == Some(b".sync".as_slice())
                    || kind.intersects(
                        ReadFlags::ISDIR
                            | ReadFlags::QUEUE_OVERFLOW
                            | ReadFlags::MOVE_SELF
                            | ReadFlags::DELETE_SELF,
                    )
                {
                    self.rebuild = true;
                }
                if name.is_none_or(visible_name) {
                    changed = true;
                }
            }
            changed
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{relevant_fsevent, FseventPending, StreamRetry};
    #[cfg(test)]
    use super::{FSEVENT_HISTORY_DONE, FSEVENT_REPLACE_STREAM};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{c_void, CStr};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    #[cfg(test)]
    use std::path::Path;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFIndex = isize;
    type CFStringEncoding = u32;
    type CFTimeInterval = f64;
    type FSEventStreamRef = *mut c_void;
    type ConstFSEventStreamRef = *const c_void;
    type FSEventStreamEventId = u64;
    type FSEventStreamCreateFlags = u32;
    type FSEventStreamEventFlags = u32;
    type DispatchQueue = *mut c_void;

    const CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const FSEVENT_STREAM_EVENT_ID_SINCE_NOW: FSEventStreamEventId = u64::MAX;
    const FSEVENT_STREAM_CREATE_FLAG_NO_DEFER: FSEventStreamCreateFlags = 0x0000_0002;
    const FSEVENT_STREAM_CREATE_FLAG_WATCH_ROOT: FSEventStreamCreateFlags = 0x0000_0004;
    const FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS: FSEventStreamCreateFlags = 0x0000_0010;

    #[repr(C)]
    struct CFArrayCallBacks {
        version: CFIndex,
        retain: *const c_void,
        release: *const c_void,
        copy_description: *const c_void,
        equal: *const c_void,
    }

    #[repr(C)]
    struct FSEventStreamContext {
        version: CFIndex,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
    }

    type FSEventStreamCallback = unsafe extern "C" fn(
        stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        event_ids: *const FSEventStreamEventId,
    );

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeArrayCallBacks: CFArrayCallBacks;
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *const *const c_void,
            num_values: CFIndex,
            call_backs: *const CFArrayCallBacks,
        ) -> CFArrayRef;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "CoreServices", kind = "framework")]
    extern "C" {
        fn FSEventStreamCreate(
            allocator: CFAllocatorRef,
            callback: FSEventStreamCallback,
            context: *mut FSEventStreamContext,
            paths_to_watch: CFArrayRef,
            since_when: FSEventStreamEventId,
            latency: CFTimeInterval,
            flags: FSEventStreamCreateFlags,
        ) -> FSEventStreamRef;
        fn FSEventStreamSetDispatchQueue(stream_ref: FSEventStreamRef, q: DispatchQueue);
        fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> u8;
        #[cfg(test)]
        fn FSEventStreamFlushSync(stream_ref: FSEventStreamRef);
        fn FSEventStreamStop(stream_ref: FSEventStreamRef);
        fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
        fn FSEventStreamRelease(stream_ref: FSEventStreamRef);
    }

    extern "C" {
        fn dispatch_queue_create(label: *const libc::c_char, attr: *const c_void) -> DispatchQueue;
        fn dispatch_release(object: *mut c_void);
    }

    struct CallbackState {
        roots: Vec<(PathBuf, Vec<u8>)>,
        signal: Arc<(Mutex<FseventPending>, Condvar)>,
    }

    unsafe extern "C" fn release_state(info: *const c_void) {
        if !info.is_null() {
            drop(Box::from_raw(info as *mut CallbackState));
        }
    }

    unsafe extern "C" fn on_fsevents(
        _stream_ref: ConstFSEventStreamRef,
        client_callback_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const FSEventStreamEventFlags,
        _event_ids: *const FSEventStreamEventId,
    ) {
        if client_callback_info.is_null() || event_paths.is_null() || event_flags.is_null() {
            return;
        }
        let state = &*(client_callback_info as *const CallbackState);
        let paths = event_paths as *const *const libc::c_char;
        let mut affected = FseventPending::default();
        #[cfg(test)]
        let mut file_events = BTreeMap::<Vec<u8>, BTreeSet<PathBuf>>::new();
        for index in 0..num_events {
            let flags = *event_flags.add(index);
            affected.record_flags(flags);
            let raw = *paths.add(index);
            if raw.is_null() {
                continue;
            }
            let path = CStr::from_ptr(raw).to_bytes();
            #[cfg(test)]
            eprintln!(
                "FSEvents path={:?} flags={flags:#010x}",
                String::from_utf8_lossy(path)
            );
            #[cfg(test)]
            let mut event_roots = (flags & (FSEVENT_HISTORY_DONE | FSEVENT_REPLACE_STREAM | 0x7)
                == 0)
                .then(|| file_events.entry(path.to_vec()).or_default());
            for (root, canonical) in &state.roots {
                if relevant_fsevent(path, flags, canonical) {
                    affected.roots.insert(root.clone());
                    #[cfg(test)]
                    if let Some(roots) = event_roots.as_deref_mut() {
                        roots.insert(root.clone());
                    }
                }
            }
        }
        if affected.replace_stream {
            // Wake the daemon once, even when a lifecycle record has no usable path.
            affected
                .roots
                .extend(state.roots.iter().map(|(root, _)| root.clone()));
        }
        if affected.replace_stream || !affected.roots.is_empty() {
            let (lock, condvar) = &*state.signal;
            if let Ok(mut dirty) = lock.lock() {
                dirty.roots.extend(affected.roots);
                dirty.replace_stream |= affected.replace_stream;
                #[cfg(test)]
                dirty.record_test_events(&mut file_events);
                condvar.notify_one();
            }
        }
    }

    pub(super) struct Watch {
        queue: DispatchQueue,
        stream: FSEventStreamRef,
        roots: BTreeMap<PathBuf, PathBuf>,
        signal: Arc<(Mutex<FseventPending>, Condvar)>,
        retry: StreamRetry,
    }

    impl Watch {
        pub(super) fn new() -> Option<Self> {
            let label = c"org.rustle-sync.fsevents";
            // SAFETY: label is a static NUL-terminated C string and attr is NULL for a serial queue.
            let queue = unsafe { dispatch_queue_create(label.as_ptr(), ptr::null()) };
            if queue.is_null() {
                return None;
            }
            Some(Self {
                queue,
                stream: ptr::null_mut(),
                roots: BTreeMap::new(),
                signal: Arc::new((Mutex::new(FseventPending::default()), Condvar::new())),
                retry: StreamRetry::new(),
            })
        }

        fn note_failure(&mut self, now: Instant) {
            if self.retry.record_failure(now) {
                eprintln!("FSEvents stream unavailable; periodic scans continue while retrying");
            }
        }

        fn stop_stream(&mut self) {
            if !self.stream.is_null() {
                // SAFETY: self.stream was created by FSEventStreamCreate and scheduled on self.queue.
                unsafe {
                    FSEventStreamStop(self.stream);
                    FSEventStreamInvalidate(self.stream);
                    FSEventStreamRelease(self.stream);
                }
                self.stream = ptr::null_mut();
            }
        }

        pub(super) fn refresh(&mut self, roots: BTreeSet<PathBuf>) {
            let resolved: BTreeMap<_, _> = roots
                .into_iter()
                .filter_map(|path| {
                    let canonical = fs::canonicalize(&path).ok()?;
                    canonical.is_dir().then_some((path, canonical))
                })
                .collect();
            let replace_stream = self
                .signal
                .0
                .lock()
                .map(|mut pending| pending.take_stream_replacement())
                .unwrap_or(false);
            let now = Instant::now();
            let roots_changed = resolved != self.roots;
            if !replace_stream && !roots_changed {
                if !self.stream.is_null() || self.roots.is_empty() {
                    return;
                }
                if !self.retry.due(now) {
                    return;
                }
            }
            self.stop_stream();
            self.roots = resolved;
            if self.roots.is_empty() {
                self.retry.reset();
                return;
            }
            let canonical: BTreeSet<_> = self.roots.values().collect();
            let expected = canonical.len();
            let mut cf_strings = Vec::with_capacity(expected);
            for path in canonical {
                let raw = path.as_os_str().as_bytes();
                // SAFETY: raw points to valid UTF-8/path bytes for the duration of the call.
                let cf = unsafe {
                    CFStringCreateWithBytes(
                        ptr::null(),
                        raw.as_ptr(),
                        raw.len() as CFIndex,
                        CF_STRING_ENCODING_UTF8,
                        0,
                    )
                };
                if !cf.is_null() {
                    cf_strings.push(cf);
                }
            }
            if cf_strings.len() != expected || cf_strings.is_empty() {
                for cf in cf_strings {
                    unsafe { CFRelease(cf) };
                }
                self.note_failure(now);
                return;
            }
            // SAFETY: cf_strings contains valid retained CFStringRef pointers.
            let array = unsafe {
                CFArrayCreate(
                    ptr::null(),
                    cf_strings.as_ptr(),
                    cf_strings.len() as CFIndex,
                    &kCFTypeArrayCallBacks,
                )
            };
            for cf in cf_strings {
                unsafe { CFRelease(cf) };
            }
            if array.is_null() {
                self.note_failure(now);
                return;
            }
            let state = Box::into_raw(Box::new(CallbackState {
                roots: self
                    .roots
                    .iter()
                    .map(|(root, path)| (root.clone(), path.as_os_str().as_bytes().to_vec()))
                    .collect(),
                signal: Arc::clone(&self.signal),
            }));
            let mut context = FSEventStreamContext {
                version: 0,
                info: state as *mut c_void,
                retain: None,
                release: Some(release_state),
                copy_description: None,
            };
            let flags = FSEVENT_STREAM_CREATE_FLAG_NO_DEFER
                | FSEVENT_STREAM_CREATE_FLAG_WATCH_ROOT
                | FSEVENT_STREAM_CREATE_FLAG_FILE_EVENTS;
            // SAFETY: context and array are valid for FSEventStreamCreate; array is released below.
            let stream = unsafe {
                FSEventStreamCreate(
                    ptr::null(),
                    on_fsevents,
                    &mut context,
                    array,
                    FSEVENT_STREAM_EVENT_ID_SINCE_NOW,
                    0.05,
                    flags,
                )
            };
            unsafe { CFRelease(array) };
            if stream.is_null() {
                unsafe { release_state(state as *const c_void) };
                self.note_failure(now);
                return;
            }
            unsafe {
                FSEventStreamSetDispatchQueue(stream, self.queue);
                if FSEventStreamStart(stream) == 0 {
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    self.note_failure(now);
                    return;
                }
            }
            self.stream = stream;
            if self.retry.record_success() {
                eprintln!("FSEvents monitoring recovered");
            }
            // SINCE_NOW does not replay writes made during stream replacement.
            let (lock, condvar) = &*self.signal;
            if let Ok(mut pending) = lock.lock() {
                pending.roots.extend(self.roots.keys().cloned());
                condvar.notify_one();
            }
        }

        #[cfg(test)]
        pub(super) fn expect_test_event(&self, path: &Path) {
            assert!(!self.stream.is_null(), "FSEvents stream did not start");
            let (lock, _) = &*self.signal;
            let mut pending = lock.lock().expect("FSEvents pending queue");
            pending.expected_test_path = Some(path.as_os_str().as_bytes().to_vec());
            pending.test_event_roots = None;
        }

        #[cfg(test)]
        pub(super) fn flush_test_events(&self) {
            assert!(!self.stream.is_null(), "FSEvents stream did not start");
            // SAFETY: the stream is started. This is called by the test thread,
            // not the callback queue, and without holding the pending mutex.
            // FlushSync reduces queued startup notifications, but the OS can
            // still generate additional records for the same operation later.
            unsafe { FSEventStreamFlushSync(self.stream) };
        }

        #[cfg(test)]
        pub(super) fn take_test_event(&self, timeout: Duration) -> Option<BTreeSet<PathBuf>> {
            let (lock, condvar) = &*self.signal;
            let guard = lock.lock().expect("FSEvents pending queue");
            let (mut pending, _) = condvar
                .wait_timeout_while(guard, timeout, |pending| pending.test_event_roots.is_none())
                .expect("wait for FSEvents callback");
            // The callback records exact-path routing and merges the complete
            // dirty batch under the same mutex. Other genuine events may
            // affect sibling roots in that batch, including late mkdir flags.
            pending.take_test_routing()
        }

        pub(super) fn wait(&mut self, timeout: Duration) -> Option<BTreeSet<PathBuf>> {
            let (lock, condvar) = &*self.signal;
            let guard = lock.lock().ok()?;
            let (mut guard, _) = condvar
                .wait_timeout_while(guard, timeout, |dirty| dirty.roots.is_empty())
                .ok()?;
            guard.take_scan()
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            self.stop_stream();
            if !self.queue.is_null() {
                // SAFETY: self.queue was created by dispatch_queue_create and no stream remains attached.
                unsafe { dispatch_release(self.queue) };
                self.queue = ptr::null_mut();
            }
        }
    }
}

#[cfg(any(target_os = "windows", test))]
#[path = "watch/windows.rs"]
mod windows;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::time::Duration;

    pub(super) struct Watch;

    impl Watch {
        pub(super) fn new() -> Option<Self> {
            None
        }

        pub(super) fn refresh(&mut self, _roots: BTreeSet<PathBuf>) {}

        pub(super) fn wait(&mut self, _timeout: Duration) -> bool {
            false
        }
    }
}

pub(super) struct Watch(platform::Watch);

impl Watch {
    pub(super) fn new() -> Option<Self> {
        platform::Watch::new().map(Self)
    }

    pub(super) fn refresh(&mut self, roots: BTreeSet<PathBuf>) {
        self.0.refresh(roots);
    }

    /// None means no notification; an inner None requests a full scan.
    pub(super) fn wait(&mut self, timeout: Duration) -> Option<Option<BTreeSet<PathBuf>>> {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            self.0.wait(timeout).map(Some)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            self.0.wait(timeout).then_some(None)
        }
    }
}

#[cfg(any(target_os = "macos", test))]
struct StreamRetry {
    retry_at: Option<std::time::Instant>,
    delay: Duration,
    degraded: bool,
}

#[cfg(any(target_os = "macos", test))]
impl StreamRetry {
    const INITIAL: Duration = Duration::from_millis(200);
    const MAXIMUM: Duration = Duration::from_secs(5);

    fn new() -> Self {
        Self {
            retry_at: None,
            delay: Self::INITIAL,
            degraded: false,
        }
    }

    fn due(&self, now: std::time::Instant) -> bool {
        self.retry_at.is_none_or(|deadline| now >= deadline)
    }

    /// Returns true on the initial transition into degraded operation.
    fn record_failure(&mut self, now: std::time::Instant) -> bool {
        let first = !self.degraded;
        self.degraded = true;
        self.retry_at = Some(now + self.delay);
        self.delay = (self.delay * 2).min(Self::MAXIMUM);
        first
    }

    /// Returns true when recovering from a degraded state.
    fn record_success(&mut self) -> bool {
        let recovered = self.degraded;
        self.reset();
        recovered
    }

    fn reset(&mut self) {
        self.retry_at = None;
        self.delay = Self::INITIAL;
        self.degraded = false;
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Default)]
struct FseventPending {
    roots: BTreeSet<PathBuf>,
    replace_stream: bool,
    #[cfg(test)]
    expected_test_path: Option<Vec<u8>>,
    #[cfg(test)]
    test_event_roots: Option<BTreeSet<PathBuf>>,
}

#[cfg(any(target_os = "macos", test))]
impl FseventPending {
    fn record_flags(&mut self, flags: u32) {
        if flags & FSEVENT_HISTORY_DONE == 0 && flags & FSEVENT_REPLACE_STREAM != 0 {
            // A replacement or remount can keep exactly the same canonical path.
            self.replace_stream = true;
        }
    }

    #[cfg(test)]
    fn record_test_events(
        &mut self,
        file_events: &mut std::collections::BTreeMap<Vec<u8>, BTreeSet<PathBuf>>,
    ) {
        if let Some(roots) = self
            .expected_test_path
            .as_ref()
            .and_then(|expected| file_events.remove(expected))
        {
            self.test_event_roots
                .get_or_insert_with(BTreeSet::new)
                .extend(roots);
        }
    }

    #[cfg(test)]
    fn take_test_routing(&mut self) -> Option<BTreeSet<PathBuf>> {
        self.expected_test_path = None;
        let event_roots = self.test_event_roots.take()?;
        let scan_roots = self.take_scan().expect("native event did not wake a scan");
        assert!(
            event_roots.is_subset(&scan_roots),
            "native event roots lost from scan"
        );
        Some(event_roots)
    }

    fn take_scan(&mut self) -> Option<BTreeSet<PathBuf>> {
        (!self.roots.is_empty()).then(|| std::mem::take(&mut self.roots))
    }

    fn take_stream_replacement(&mut self) -> bool {
        std::mem::take(&mut self.replace_stream)
    }
}

#[cfg(any(target_os = "macos", test))]
const FSEVENT_HISTORY_DONE: u32 = 0x0000_0010;
#[cfg(any(target_os = "macos", test))]
const FSEVENT_REPLACE_STREAM: u32 = 0x0000_0020 | 0x0000_0040 | 0x0000_0080; // RootChanged | Mount | Unmount

#[cfg(any(target_os = "macos", test))]
fn relevant_fsevent(path: &[u8], flags: u32, root: &[u8]) -> bool {
    const MUST_SCAN_SUBDIRS: u32 = 0x0000_0001;
    const USER_DROPPED: u32 = 0x0000_0002;
    const KERNEL_DROPPED: u32 = 0x0000_0004;
    if flags & FSEVENT_HISTORY_DONE != 0 {
        return false;
    }
    if flags & (USER_DROPPED | KERNEL_DROPPED | FSEVENT_REPLACE_STREAM) != 0 {
        return true;
    }
    fn trim(mut out: &[u8]) -> &[u8] {
        while out.len() > 1 && out.ends_with(b"/") {
            out = &out[..out.len() - 1];
        }
        out
    }
    let path = trim(path);
    let root = trim(root);
    if path == root {
        return true;
    }
    if flags & MUST_SCAN_SUBDIRS != 0 {
        // Coalescing requests a recursive scan beneath the reported path.
        // Only a dropped-event flag makes the rest of the stream unreliable.
        fn contains(parent: &[u8], child: &[u8]) -> bool {
            parent == b"/"
                || child
                    .strip_prefix(parent)
                    .is_some_and(|suffix| suffix.starts_with(b"/"))
        }
        // An empty event path cannot identify the affected subtree.
        return path.is_empty() || contains(root, path) || contains(path, root);
    }
    let relative = if root == b"/" {
        path.strip_prefix(b"/")
    } else {
        path.strip_prefix(root)
            .and_then(|rest| rest.strip_prefix(b"/"))
    };
    let Some(relative) = relative else {
        return false;
    };
    match relative {
        b".sync" | b".sync/IgnoreList" | b".sync/StreamsList" => true,
        _ if relative.starts_with(b".sync/") => false,
        _ => relative.split(|&byte| byte == b'/').all(visible_name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsevent_retry_backoff_is_bounded_and_recovers() {
        let mut retry = StreamRetry::new();
        let t0 = std::time::Instant::now();
        assert!(retry.due(t0));
        assert!(retry.record_failure(t0));
        assert!(!retry.due(t0 + Duration::from_millis(100)));
        assert!(retry.due(t0 + Duration::from_millis(200)));
        assert!(!retry.record_failure(t0 + Duration::from_millis(200)));
        assert!(!retry.due(t0 + Duration::from_millis(500)));
        assert!(retry.due(t0 + Duration::from_millis(600)));
        // Exponential delays: 800ms, 1600ms, 3200ms, then capped at 5s.
        for expected_ms in [800_u64, 1600, 3200, 5000, 5000, 5000] {
            let now = t0 + Duration::from_secs(10) + Duration::from_millis(expected_ms);
            assert!(!retry.record_failure(now));
            assert!(!retry.due(now + Duration::from_millis(expected_ms - 1)));
            assert!(retry.due(now + Duration::from_millis(expected_ms)));
        }
        assert!(retry.record_success());
        assert!(!retry.record_success());
        assert!(retry.due(t0));
    }

    #[test]
    fn root_lifecycle_notifications_survive_pending_scan_drain() {
        let root = PathBuf::from("/private/tmp/share");
        for flag in [0x20, 0x40, 0x80] {
            let mut pending = FseventPending::default();
            pending.roots.insert(root.clone());
            pending.record_flags(flag);
            assert_eq!(pending.take_scan(), Some(BTreeSet::from([root.clone()])));
            assert!(pending.take_stream_replacement());
            assert!(!pending.take_stream_replacement());
        }
        let mut pending = FseventPending::default();
        for flag in [0, 0x1, 0x2, 0x4, FSEVENT_HISTORY_DONE | 0x20] {
            pending.record_flags(flag);
            assert!(!pending.take_stream_replacement());
        }
    }

    #[test]
    fn fsevent_filter_matches_visible_and_rule_files() {
        let hit = |path: &[u8], flags: u32| relevant_fsevent(path, flags, b"/private/tmp/share");
        assert!(hit(b"/private/tmp/share/hello.txt", 0));
        assert!(hit(b"/private/tmp/share/nested/file.txt", 0));
        assert!(hit(b"/private/tmp/share/.sync", 0));
        assert!(hit(b"/private/tmp/share/.sync/IgnoreList", 0));
        assert!(hit(b"/private/tmp/share/.sync/StreamsList", 0));
        assert!(!hit(b"/private/tmp/share/.sync/Archive/old.txt", 0));
        assert!(!hit(b"/private/tmp/share/.rustle-sync-1234.tmp", 0));
        assert!(!hit(b"/private/tmp/other/hello.txt", 0));
        assert!(!hit(b"/private/tmp/share/hello.txt", 0x0000_0010));
        assert!(hit(b"/private/tmp/other", 0x0000_0020));
        assert!(!relevant_fsevent(
            b"/private/tmp/share/nested/file.txt",
            0,
            b"/private/tmp/share-sibling"
        ));
        assert!(relevant_fsevent(
            b"/private/tmp/share/nested/file.txt",
            0,
            b"/"
        ));
    }

    #[test]
    fn coalesced_fsevents_scan_only_intersecting_roots_unless_events_were_dropped() {
        let share = b"/private/tmp/share";
        let sibling = b"/private/tmp/sibling";
        let nested = b"/private/tmp/share/nested";
        assert!(relevant_fsevent(nested, 0x1, share));
        assert!(!relevant_fsevent(nested, 0x1, sibling));
        assert!(!relevant_fsevent(b"/private/tmp/share-other", 0x1, share));
        for root in [share.as_slice(), sibling.as_slice()] {
            assert!(relevant_fsevent(b"/private/tmp/", 0x1, root));
            assert!(relevant_fsevent(b"/", 0x1, root));
            assert!(relevant_fsevent(b"", 0x1, root));
            assert!(relevant_fsevent(nested, 0x1 | 0x2, root));
            assert!(relevant_fsevent(nested, 0x1 | 0x4, root));
        }
    }

    #[test]
    fn native_test_routing_distinguishes_delayed_sibling_from_target_event() {
        use std::collections::BTreeMap;
        let share = b"/private/tmp/share";
        let sibling = b"/private/tmp/sibling";
        let target = b"/private/tmp/share/nested/hello.txt";
        let share_path = PathBuf::from("/private/tmp/share");
        let sibling_path = PathBuf::from("/private/tmp/sibling");
        let mut pending = FseventPending {
            expected_test_path: Some(target.to_vec()),
            ..Default::default()
        };
        // A late directory creation record and a new file can be delivered
        // in one native batch. Both must wake their respective roots.
        let mut events = BTreeMap::new();
        for (path, flags) in [
            (b"/private/tmp/sibling/watch-ready".as_slice(), 0x28100),
            (target.as_slice(), 0x19100),
        ] {
            let mut event_roots = BTreeSet::new();
            for (canonical, root) in [
                (share.as_slice(), &share_path),
                (sibling.as_slice(), &sibling_path),
            ] {
                if relevant_fsevent(path, flags, canonical) {
                    event_roots.insert(root.clone());
                    pending.roots.insert(root.clone());
                }
            }
            events.insert(path.to_vec(), event_roots);
        }
        assert_eq!(
            pending.roots,
            BTreeSet::from([share_path.clone(), sibling_path])
        );
        pending.record_test_events(&mut events);
        assert_eq!(
            pending.take_test_routing(),
            Some(BTreeSet::from([share_path]))
        );
        assert!(pending.roots.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_fsevents_detects_file_and_ignore_list_changes() {
        use std::fs;
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("share");
        let ignore_list = root.join(".sync/IgnoreList");
        fs::create_dir_all(ignore_list.parent().unwrap()).expect("sync dir");
        fs::write(&ignore_list, b"").expect("initial ignore list");
        let mut watch = Watch::new().expect("macOS FSEvents watcher");
        let mut roots = BTreeSet::new();
        roots.insert(root.clone());
        let sibling = tmp.path().join("sibling");
        fs::create_dir_all(&sibling).expect("mkdir sibling");
        roots.insert(sibling.clone());
        watch.refresh(roots);
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Some(BTreeSet::from([root.clone(), sibling.clone()]))),
            "FSEvents did not reconcile both registered roots"
        );

        // Directory-creation records can arrive after the stream starts.
        // Prove the sibling is watched before testing the nested file.
        let timeout = Duration::from_secs(4);
        // One mkdir can produce separate inode and creation callbacks, even
        // after FlushSync. Assert the actual marker record's routing, not the
        // accumulated scan set, which can legitimately contain other roots.
        let marker = sibling.join("watch-ready");
        let canonical_sibling = sibling.canonicalize().expect("canonical sibling");
        watch
            .0
            .expect_test_event(&canonical_sibling.join("watch-ready"));
        fs::create_dir(&marker).expect("create startup marker");
        watch.0.flush_test_events();
        assert_eq!(
            watch.0.take_test_event(timeout),
            Some(BTreeSet::from([sibling.clone()])),
            "FSEvents did not route the startup marker only to its root"
        );

        let file = root.join("nested").join("hello.txt");
        let canonical_root = root.canonicalize().expect("canonical share");
        watch
            .0
            .expect_test_event(&canonical_root.join("nested/hello.txt"));
        fs::create_dir_all(file.parent().unwrap()).expect("nested");
        fs::write(&file, b"hello macos").expect("write");
        assert_eq!(
            watch.0.take_test_event(timeout),
            Some(BTreeSet::from([root.clone()])),
            "FSEvents did not route the nested file event only to the changed root"
        );

        watch
            .0
            .expect_test_event(&canonical_root.join(".sync/IgnoreList"));
        fs::write(&ignore_list, b"*.tmp\n").expect("update ignore list");
        assert_eq!(
            watch.0.take_test_event(timeout),
            Some(BTreeSet::from([root])),
            "FSEvents did not notify for .sync/IgnoreList"
        );
    }
}
