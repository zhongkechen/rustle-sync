// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

use crate::folder::visible_name;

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
