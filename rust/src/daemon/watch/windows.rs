// SPDX-License-Identifier: MPL-2.0
//! Windows recursive notifications are scan hints, never evidence of deletion.
//! The daemon's scanner remains responsible for checking persisted root identity.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Notice {
    Filtered,
    Changed,
    Lost,
}

#[cfg(target_os = "windows")]
impl Notice {
    fn needs_scan(self) -> bool {
        self != Self::Filtered
    }
}

/// FILE_NOTIFY_INFORMATION is a chain of DWORD-aligned, variable-length UTF-16
/// records. Only classification happens here; no event path is opened.
fn classify(data: &[u8]) -> Notice {
    let mut offset = 0;
    let mut dirty = false;
    loop {
        let Some(header) = data.get(offset..).and_then(|tail| tail.get(..12)) else {
            return Notice::Lost;
        };
        let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap()) as usize;
        let (next, action, length) = (word(0), word(4), word(8));
        if !(1..=5).contains(&action) || length == 0 || length % 2 != 0 {
            return Notice::Lost;
        }
        let Some(end) = offset
            .checked_add(12)
            .and_then(|start| start.checked_add(length))
        else {
            return Notice::Lost;
        };
        let Some(raw) = data.get(offset + 12..end) else {
            return Notice::Lost;
        };
        let name: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let Ok(name) = String::from_utf16(&name) else {
            return Notice::Lost;
        };
        let parts: Vec<_> = name.split('\\').collect();
        if parts.iter().any(|part| {
            part.is_empty() || matches!(*part, "." | "..") || part.contains(['/', '\0'])
        }) {
            return Notice::Lost;
        }
        // Same conservative filtering as the Python notification primitive.
        // An unexpected case/spelling is treated as visible, not discarded.
        if parts[0] == ".sync" {
            dirty |= parts.len() == 1
                || (parts.len() == 2
                    && (parts[1].eq_ignore_ascii_case("IgnoreList")
                        || parts[1].eq_ignore_ascii_case("StreamsList")));
        } else {
            dirty |= !parts.iter().any(|part| part.starts_with(".rustle-sync-"));
        }
        if next == 0 {
            return if data.len() - end > 3 || data[end..].iter().any(|&byte| byte != 0) {
                Notice::Lost
            } else if dirty {
                Notice::Changed
            } else {
                Notice::Filtered
            };
        }
        let Some(following) = offset.checked_add(next) else {
            return Notice::Lost;
        };
        if next % 4 != 0 || following < end || following >= data.len() {
            return Notice::Lost;
        }
        offset = following;
    }
}

#[cfg(target_os = "windows")]
mod native {
    use super::{classify, Notice};
    use std::cell::UnsafeCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::{Component, Path, PathBuf, Prefix};
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    type Dword = u32;
    type Bool = i32;

    const INVALID_HANDLE: RawHandle = -1isize as RawHandle;
    const ACCESS_ATTRIBUTES: Dword = 0x80;
    const ACCESS_LIST_DIRECTORY: Dword = 1;
    const SHARE_ALL: Dword = 1 | 2 | 4;
    const OPEN_EXISTING: Dword = 3;
    const BACKUP_SEMANTICS: Dword = 0x0200_0000;
    const OPEN_REPARSE_POINT: Dword = 0x0020_0000;
    const OVERLAPPED_FLAG: Dword = 0x4000_0000;
    const DIRECTORY: Dword = 0x10;
    const REPARSE_POINT: Dword = 0x400;
    const DRIVE_FIXED: Dword = 3;
    const NOTIFY_MASK: Dword = 1 | 2 | 4 | 8 | 16 | 64 | 256;
    const ERROR_IO_INCOMPLETE: i32 = 996;
    const ERROR_IO_PENDING: i32 = 997;
    const ERROR_NOTIFY_ENUM_DIR: i32 = 1022;
    const ERROR_MORE_DATA: i32 = 234;
    const BUFFER_SIZE: usize = 65_536;
    const MAX_ACTIVE_ROOTS: usize = 128;
    const POLL_INTERVAL: Duration = Duration::from_millis(50);
    const CHECK_IDENTITY: Duration = Duration::from_secs(1);
    const INITIAL_RETRY: Duration = Duration::from_millis(200);
    const MAX_RETRY: Duration = Duration::from_secs(5);

    // Windows OVERLAPPED's offset union is initially zero. Both the struct and
    // kernel-written buffer stay in stable aligned heap allocations until the
    // one outstanding operation is completed, including during cancellation.
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: Dword,
        offset_high: Dword,
        event: RawHandle,
    }

    impl Overlapped {
        fn new(event: RawHandle) -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event,
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: Dword,
        high: Dword,
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileInformation {
        attributes: Dword,
        created: FileTime,
        accessed: FileTime,
        written: FileTime,
        volume: Dword,
        size_high: Dword,
        size_low: Dword,
        links: Dword,
        index_high: Dword,
        index_low: Dword,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: Dword,
            share: Dword,
            security: *mut c_void,
            creation: Dword,
            flags: Dword,
            template: RawHandle,
        ) -> RawHandle;
        fn CreateEventW(
            security: *mut c_void,
            manual_reset: Bool,
            initial_state: Bool,
            name: *const u16,
        ) -> RawHandle;
        fn ResetEvent(event: RawHandle) -> Bool;
        fn GetFileInformationByHandle(handle: RawHandle, info: *mut FileInformation) -> Bool;
        fn GetDriveTypeW(root: *const u16) -> Dword;
        fn GetVolumeInformationByHandleW(
            file: RawHandle,
            volume: *mut u16,
            volume_length: Dword,
            serial: *mut Dword,
            maximum_component: *mut Dword,
            flags: *mut Dword,
            filesystem: *mut u16,
            filesystem_length: Dword,
        ) -> Bool;
        fn ReadDirectoryChangesW(
            directory: RawHandle,
            buffer: *mut c_void,
            length: Dword,
            subtree: Bool,
            mask: Dword,
            returned: *mut Dword,
            overlapped: *mut Overlapped,
            completion: *mut c_void,
        ) -> Bool;
        fn GetOverlappedResult(
            file: RawHandle,
            overlapped: *mut Overlapped,
            transferred: *mut Dword,
            wait: Bool,
        ) -> Bool;
        fn CancelIoEx(file: RawHandle, overlapped: *mut Overlapped) -> Bool;
    }

    fn open_directory(path: &Path, watch: bool) -> io::Result<OwnedHandle> {
        // The first backend targets ordinary absolute drive-letter paths;
        // UNC/device paths need separate filesystem/lifecycle validation.
        let drive = match path.components().next() {
            Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported watch root",
                    ))
                }
            },
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported watch root",
                ))
            }
        };
        let drive_root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: the root argument is a terminated drive-letter path. Do not
        // arm remote or removable providers with unverified cancellation.
        if unsafe { GetDriveTypeW(drive_root.as_ptr()) } != DRIVE_FIXED {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "watch root is not on a fixed drive",
            ));
        }
        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in watch root",
            ));
        }
        name.push(0);
        let access = ACCESS_ATTRIBUTES | if watch { ACCESS_LIST_DIRECTORY } else { 0 };
        let flags = BACKUP_SEMANTICS | OPEN_REPARSE_POINT | if watch { OVERLAPPED_FLAG } else { 0 };
        // SAFETY: name is a terminated Windows path; the directory is opened
        // read-only, without following a final reparse point.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                SHARE_ALL,
                ptr::null_mut(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE || handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: a successful CreateFileW returns a unique owned handle.
            Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
        }
    }

    fn identity(directory: &OwnedHandle) -> io::Result<(Dword, u64)> {
        let mut info = FileInformation::default();
        // SAFETY: both arguments remain valid for this synchronous query.
        if unsafe { GetFileInformationByHandle(directory.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let index = (u64::from(info.index_high) << 32) | u64::from(info.index_low);
        if info.attributes & DIRECTORY == 0 || info.attributes & REPARSE_POINT != 0 || index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unusable watch root identity",
            ));
        }
        Ok((info.volume, index))
    }

    struct DirectoryWatch {
        directory: OwnedHandle,
        event: OwnedHandle,
        identity: (Dword, u64),
        buffer: Box<UnsafeCell<[u32; BUFFER_SIZE / 4]>>,
        overlapped: Box<UnsafeCell<Overlapped>>,
        length: usize,
        pending: bool,
    }

    impl DirectoryWatch {
        fn open(path: &Path) -> io::Result<Self> {
            Self::open_with_buffer(path, BUFFER_SIZE)
        }

        fn open_with_buffer(path: &Path, length: usize) -> io::Result<Self> {
            assert!((12..=BUFFER_SIZE).contains(&length) && length % 4 == 0);
            let directory = open_directory(path, true)?;
            let identity = identity(&directory)?;
            let mut filesystem = [0u16; 32];
            // SAFETY: query the actual opened volume. Other outputs are
            // optional; the filesystem buffer has the supplied WCHAR count.
            if unsafe {
                GetVolumeInformationByHandleW(
                    directory.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    filesystem.as_mut_ptr(),
                    filesystem.len() as Dword,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let end = filesystem
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(filesystem.len());
            if filesystem[..end] != [b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16] {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "watch root is not NTFS",
                ));
            }
            // SAFETY: create a new unnamed manual-reset event.
            let raw_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            if raw_event.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: CreateEventW returned a unique owned event handle.
            let event = unsafe { OwnedHandle::from_raw_handle(raw_event) };
            let mut watch = Self {
                directory,
                event,
                identity,
                buffer: Box::new(UnsafeCell::new([0; BUFFER_SIZE / 4])),
                overlapped: Box::new(UnsafeCell::new(Overlapped::new(raw_event))),
                length,
                pending: false,
            };
            watch.arm()?;
            Ok(watch)
        }

        fn arm(&mut self) -> io::Result<()> {
            assert!(!self.pending);
            // SAFETY: the previous operation has completed; both stable
            // allocations can be initialized and handed to the kernel again.
            unsafe {
                if ResetEvent(self.event.as_raw_handle()) == 0 {
                    return Err(io::Error::last_os_error());
                }
                *self.overlapped.get() = Overlapped::new(self.event.as_raw_handle());
                if ReadDirectoryChangesW(
                    self.directory.as_raw_handle(),
                    self.buffer.get().cast(),
                    self.length as Dword,
                    1,
                    NOTIFY_MASK,
                    ptr::null_mut(),
                    self.overlapped.get(),
                    ptr::null_mut(),
                ) == 0
                {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(ERROR_IO_PENDING) {
                        return Err(error);
                    }
                }
            }
            self.pending = true;
            Ok(())
        }

        fn current(&self, path: &Path) -> io::Result<bool> {
            identity(&open_directory(path, false)?).map(|seen| seen == self.identity)
        }

        fn poll(&mut self) -> io::Result<Option<Notice>> {
            assert!(self.pending);
            let mut transferred = 0;
            // SAFETY: query the outstanding operation, without accessing the
            // buffer until the kernel reports terminal completion.
            let result = unsafe {
                GetOverlappedResult(
                    self.directory.as_raw_handle(),
                    self.overlapped.get(),
                    &mut transferred,
                    0,
                )
            };
            let notice = if result == 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(ERROR_IO_INCOMPLETE) => return Ok(None),
                    Some(ERROR_NOTIFY_ENUM_DIR | ERROR_MORE_DATA) => Notice::Lost,
                    _ => return Err(error), // Drop cancels/drains even on a query error.
                }
            } else if transferred as usize > self.length {
                Notice::Lost
            } else {
                // SAFETY: completion has returned; no writer uses the buffer
                // before arm() below. The reported length is within bounds.
                let bytes = unsafe {
                    std::slice::from_raw_parts(self.buffer.get().cast::<u8>(), transferred as usize)
                };
                classify(bytes)
            };
            self.pending = false;
            // Rearm before delivering the hint, including overflow/malformed
            // completions. The same directory handle retains the OS buffer.
            self.arm()?;
            Ok(Some(notice))
        }
    }

    impl Drop for DirectoryWatch {
        fn drop(&mut self) {
            if self.pending {
                // SAFETY: CancelIoEx is asynchronous (ERROR_NOT_FOUND can
                // mean completion won the race). Drain the operation while
                // its directory, event, OVERLAPPED and buffer still exist.
                // A failed terminal result (including cancellation) is fine.
                unsafe {
                    CancelIoEx(self.directory.as_raw_handle(), self.overlapped.get());
                    let mut transferred = 0;
                    GetOverlappedResult(
                        self.directory.as_raw_handle(),
                        self.overlapped.get(),
                        &mut transferred,
                        1,
                    );
                }
                self.pending = false;
            }
        }
    }

    struct Root {
        active: Option<DirectoryWatch>,
        checked: Instant,
        retry_at: Instant,
        retry_delay: Duration,
        degraded: bool,
    }

    impl Root {
        fn new(now: Instant) -> Self {
            Self {
                active: None,
                checked: now,
                retry_at: now,
                retry_delay: INITIAL_RETRY,
                degraded: false,
            }
        }

        fn fail(&mut self, now: Instant) -> bool {
            self.active = None;
            let first = !self.degraded;
            self.degraded = true;
            self.retry_at = now + self.retry_delay;
            self.retry_delay = (self.retry_delay * 2).min(MAX_RETRY);
            first
        }
    }

    pub(crate) struct Watch {
        roots: BTreeMap<PathBuf, Root>,
        dirty: BTreeSet<PathBuf>,
    }

    impl Watch {
        pub(crate) fn new() -> Option<Self> {
            Some(Self {
                roots: BTreeMap::new(),
                dirty: BTreeSet::new(),
            })
        }

        pub(crate) fn refresh(&mut self, roots: BTreeSet<PathBuf>) {
            self.roots.retain(|path, _| roots.contains(path));
            self.dirty.retain(|path| roots.contains(path));
            let now = Instant::now();
            for path in roots {
                self.roots.entry(path).or_insert_with(|| Root::new(now));
            }
            self.poll_roots(now);
        }

        fn poll_roots(&mut self, now: Instant) {
            let mut active = self
                .roots
                .values()
                .filter(|root| root.active.is_some())
                .count();
            for (path, root) in &mut self.roots {
                if let Some(watch) = &mut root.active {
                    let checked = now.saturating_duration_since(root.checked) >= CHECK_IDENTITY;
                    if checked {
                        root.checked = now;
                    }
                    let result = if checked && !watch.current(path).is_ok_and(|same| same) {
                        Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "watch root changed",
                        ))
                    } else {
                        watch.poll()
                    };
                    match result {
                        Ok(Some(notice)) if notice.needs_scan() => {
                            self.dirty.insert(path.clone());
                        }
                        Ok(_) => {}
                        Err(_) => {
                            root.fail(now);
                            active -= 1;
                            // No file action follows from loss or replacement.
                            self.dirty.insert(path.clone());
                            eprintln!("Windows notification root lost; periodic scans continue");
                        }
                    }
                } else if now >= root.retry_at && active < MAX_ACTIVE_ROOTS {
                    match DirectoryWatch::open(path) {
                        Ok(watch) => {
                            root.active = Some(watch);
                            root.checked = now;
                            root.retry_delay = INITIAL_RETRY;
                            if root.degraded {
                                eprintln!("Windows notification root recovered");
                            }
                            root.degraded = false;
                            active += 1;
                            // Arming cannot replay changes during registration
                            // or loss: scan once after the new read is armed.
                            self.dirty.insert(path.clone());
                        }
                        Err(_) => {
                            if root.fail(now) {
                                self.dirty.insert(path.clone());
                                eprintln!("Windows notification root unavailable; periodic scans continue");
                            }
                        }
                    }
                } else if active >= MAX_ACTIVE_ROOTS && !root.degraded && root.active.is_none() {
                    // Excess roots still receive ordinary periodic scans.
                    root.fail(now);
                    self.dirty.insert(path.clone());
                }
            }
        }

        pub(crate) fn wait(&mut self, timeout: Duration) -> Option<BTreeSet<PathBuf>> {
            let start = Instant::now();
            loop {
                self.poll_roots(Instant::now());
                if !self.dirty.is_empty() {
                    return Some(std::mem::take(&mut self.dirty));
                }
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return None;
                }
                // Poll rather than exceeding WaitForMultipleObjects' 64
                // handle limit. No helper thread owns a pending read.
                thread::sleep(left.min(POLL_INTERVAL));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::SystemTime;

        struct Fixture(PathBuf);

        impl Fixture {
            fn new() -> Self {
                static COUNTER: AtomicUsize = AtomicUsize::new(0);
                let stamp = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let path = std::env::temp_dir().join(format!(
                    "rustle-watch-{}-{stamp}-{}",
                    std::process::id(),
                    COUNTER.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&path).unwrap();
                Self(path)
            }

            fn directory(&self, name: &str) -> PathBuf {
                let path = self.0.join(name);
                fs::create_dir(&path).unwrap();
                path
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn expect_root(watch: &mut Watch, root: &Path) {
            let expected = BTreeSet::from([root.to_path_buf()]);
            assert_eq!(watch.wait(Duration::from_secs(5)), Some(expected));
            // Drain any additional native records for the same operation.
            let deadline = Instant::now() + Duration::from_secs(3);
            while let Some(roots) = watch.wait(Duration::from_millis(150)) {
                assert_eq!(roots, BTreeSet::from([root.to_path_buf()]));
                assert!(
                    Instant::now() < deadline,
                    "notification churn never settled"
                );
            }
        }

        #[test]
        fn real_two_root_recursive_notifications_and_rule_edits() {
            let fixture = Fixture::new();
            let first = fixture.directory("first");
            let second = fixture.directory("second");
            fs::create_dir_all(first.join("nested/deep")).unwrap();
            fs::create_dir_all(first.join(".sync/Archive")).unwrap();
            fs::create_dir_all(second.join("nested")).unwrap();
            let roots = BTreeSet::from([first.clone(), second.clone()]);
            let mut watch = Watch::new().unwrap();
            watch.refresh(roots.clone());
            assert_eq!(watch.wait(Duration::ZERO), Some(roots));
            let path = first.join("nested/deep/雪.txt");
            fs::write(&path, b"contents").unwrap();
            expect_root(&mut watch, &first);
            let stage = first.join("nested/deep/.rustle-sync-atomic.tmp");
            fs::write(&stage, b"replacement").unwrap();
            fs::rename(&stage, &path).unwrap();
            expect_root(&mut watch, &first);
            assert_eq!(fs::read(&path).unwrap(), b"replacement");
            let moved = first.join("nested/renamed.txt");
            fs::rename(&path, &moved).unwrap();
            expect_root(&mut watch, &first);
            let mut permissions = fs::metadata(&moved).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&moved, permissions).unwrap();
            expect_root(&mut watch, &first);
            let mut permissions = fs::metadata(&moved).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&moved, permissions).unwrap();
            expect_root(&mut watch, &first);
            fs::remove_file(moved).unwrap();
            expect_root(&mut watch, &first);
            for rule in ["IgnoreList", "StreamsList"] {
                fs::write(first.join(".sync").join(rule), b"rule").unwrap();
                expect_root(&mut watch, &first);
            }
            fs::write(second.join("nested/new.txt"), b"other").unwrap();
            expect_root(&mut watch, &second);
        }

        #[test]
        fn real_lost_and_replaced_root_rearms_and_reports_later_change() {
            let fixture = Fixture::new();
            let root = fixture.directory("root");
            let renamed = fixture.0.join("moved");
            let roots = BTreeSet::from([root.clone()]);
            let mut watch = Watch::new().unwrap();
            watch.refresh(roots.clone());
            assert_eq!(watch.wait(Duration::ZERO), Some(roots.clone()));
            let original = watch.roots[&root].active.as_ref().unwrap().identity;
            fs::rename(&root, &renamed).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if watch.wait(Duration::from_millis(200)) == Some(roots.clone())
                    && watch.roots[&root].active.is_none()
                {
                    break;
                }
                assert!(Instant::now() < deadline, "lost root was not invalidated");
            }
            fs::create_dir(&root).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if watch.wait(Duration::from_millis(200)) == Some(roots.clone())
                    && watch.roots[&root]
                        .active
                        .as_ref()
                        .is_some_and(|watch| watch.identity != original)
                {
                    break;
                }
                assert!(Instant::now() < deadline, "replacement root not rearmed");
            }
            fs::write(root.join("after-recovery"), b"data").unwrap();
            expect_root(&mut watch, &root);
            assert!(renamed.is_dir());
        }

        #[test]
        fn real_kernel_overflow_rearms_and_reports_another_change() {
            let fixture = Fixture::new();
            let root = fixture.directory("root");
            // A valid kernel buffer smaller than one long filename record
            // deterministically exercises native overflow, not a fake result.
            let mut watch = DirectoryWatch::open_with_buffer(&root, 64).unwrap();
            fs::create_dir(root.join("x".repeat(150))).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(notice) = watch.poll().unwrap() {
                    assert_eq!(notice, Notice::Lost, "oversized record did not report loss");
                    break;
                }
                assert!(Instant::now() < deadline, "no native overflow completion");
                thread::sleep(Duration::from_millis(20));
            }
            assert!(watch.pending);
            fs::create_dir(root.join("small")).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if watch.poll().unwrap() == Some(Notice::Changed) {
                    break;
                }
                assert!(Instant::now() < deadline, "no post-overflow notification");
                thread::sleep(Duration::from_millis(20));
            }
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> RawHandle;
            fn GetProcessHandleCount(process: RawHandle, count: *mut Dword) -> Bool;
        }

        fn handle_count() -> Dword {
            let mut count = 0;
            // SAFETY: the current process pseudo-handle is valid and count
            // is an initialized DWORD out-pointer.
            assert_ne!(
                unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) },
                0
            );
            count
        }

        #[test]
        fn real_pending_reads_cancel_without_handle_leaks() {
            let fixture = Fixture::new();
            let root = fixture.directory("root");
            // Warm up the test process and compare repeated cycles in the
            // native serial CI runner, not a mock handle accounting model.
            drop(DirectoryWatch::open(&root).unwrap());
            let before = handle_count();
            for _ in 0..32 {
                let mut watch = Watch::new().unwrap();
                watch.refresh(BTreeSet::from([root.clone()]));
                assert!(watch.roots[&root].active.as_ref().unwrap().pending);
                let start = Instant::now();
                watch.refresh(BTreeSet::new());
                assert!(watch.roots.is_empty());
                assert!(start.elapsed() < Duration::from_secs(2));
            }
            assert_eq!(handle_count(), before);
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) use native::Watch;

#[cfg(test)]
mod parser_tests {
    use super::*;

    fn record(action: u32, name: &str, next: bool) -> Vec<u8> {
        let bytes: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut data = Vec::new();
        let size = (12 + bytes.len()).next_multiple_of(4);
        data.extend_from_slice(&(if next { size as u32 } else { 0 }).to_le_bytes());
        data.extend_from_slice(&action.to_le_bytes());
        data.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        data.extend(bytes);
        data.resize(size, 0);
        data
    }

    #[test]
    fn visible_rules_and_both_rename_directions() {
        for path in [
            ".sync",
            ".sync\\IgnoreList",
            ".sync\\streamslist",
            "目录\\雪.txt",
        ] {
            assert_eq!(classify(&record(3, path, false)), Notice::Changed);
        }
        for path in [
            ".sync\\Archive\\file",
            ".sync\\ID",
            "nested\\.rustle-sync-tmp",
        ] {
            assert_eq!(classify(&record(3, path, false)), Notice::Filtered);
        }
        for (old, new) in [
            (".rustle-sync-tmp", "visible"),
            ("visible", ".rustle-sync-tmp"),
        ] {
            let mut chain = record(4, old, true);
            chain.extend(record(5, new, false));
            assert_eq!(classify(&chain), Notice::Changed);
        }
    }

    #[test]
    fn malformed_chains_and_empty_completions_require_reconciliation() {
        assert_eq!(classify(&[]), Notice::Lost);
        for path in ["", "../escape", "a\\..\\b", "\\absolute", "bad\0name"] {
            assert_eq!(classify(&record(1, path, false)), Notice::Lost);
        }
        assert_eq!(classify(&record(6, "file", false)), Notice::Lost);
        let mut invalid_utf16 = record(1, "x", false);
        invalid_utf16[12..14].copy_from_slice(&0xd800u16.to_le_bytes());
        assert_eq!(classify(&invalid_utf16), Notice::Lost);
        let mut odd = record(1, "x", false);
        odd[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(classify(&odd), Notice::Lost);
        let mut truncated = record(1, "file", false);
        truncated.truncate(13);
        assert_eq!(classify(&truncated), Notice::Lost);
        for offset in [1u32, 12, u32::MAX] {
            let mut broken = record(1, "file", false);
            broken[..4].copy_from_slice(&offset.to_le_bytes());
            assert_eq!(classify(&broken), Notice::Lost);
        }
        let mut hidden_tail = record(1, ".sync\\ID", false);
        hidden_tail.extend_from_slice(&[0; 4]);
        assert_eq!(classify(&hidden_tail), Notice::Lost);
        let mut no_final = record(1, ".sync\\ID", true);
        no_final.extend_from_slice(&[0; 3]);
        assert_eq!(classify(&no_final), Notice::Lost);
    }
}
