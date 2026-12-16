// SPDX-License-Identifier: MPL-2.0

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};

pub(crate) struct Rate {
    bytes_per_second: AtomicU64,
    enabled: AtomicBool,
    reserved_until: Mutex<Instant>,
}

impl Rate {
    fn new(kib_per_second: u64) -> Result<Self> {
        let bytes_per_second = kib_per_second
            .checked_mul(1024)
            .ok_or_else(|| anyhow::anyhow!("bandwidth limit is too large"))?;
        Ok(Self {
            bytes_per_second: AtomicU64::new(bytes_per_second),
            enabled: AtomicBool::new(true),
            reserved_until: Mutex::new(Instant::now()),
        })
    }

    pub(crate) fn update(&self, limit: i64) {
        self.enabled.store(limit != 0, Ordering::Release);
        let rate = (limit.max(0) as u64).saturating_mul(1024);
        if self.bytes_per_second.load(Ordering::Relaxed) == rate {
            return;
        }
        let mut reserved = self.reserved_until.lock().unwrap();
        self.bytes_per_second.store(rate, Ordering::Relaxed);
        *reserved = Instant::now();
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) fn chunk_size(&self, maximum: usize) -> usize {
        let rate = self.bytes_per_second.load(Ordering::Relaxed);
        if rate == 0 {
            maximum
        } else {
            maximum.min(rate.min(usize::MAX as u64) as usize)
        }
    }

    pub(crate) fn wait(&self, bytes: usize, active: impl Fn() -> bool) -> Result<()> {
        ensure!(self.enabled(), "transfer direction is paused");
        let mut reserved = self.reserved_until.lock().unwrap();
        let rate = self.bytes_per_second.load(Ordering::Relaxed);
        if rate != 0 && bytes != 0 {
            let seconds = bytes as f64 / rate as f64;
            let now = Instant::now();
            let floor = now.checked_sub(Duration::from_millis(125)).unwrap_or(now);
            let start = (*reserved).max(floor);
            let end = start + Duration::from_secs_f64(seconds);
            *reserved = end;
            drop(reserved);
            loop {
                ensure!(active() && self.enabled(), "transfer rate wait interrupted");
                let delay = end.saturating_duration_since(Instant::now());
                if delay.is_zero() {
                    break;
                }
                thread::sleep(delay.min(Duration::from_millis(100)));
            }
        }
        Ok(())
    }
}

pub(crate) struct Rates {
    pub(crate) download: Rate,
    pub(crate) upload: Rate,
}

impl Rates {
    pub(crate) fn new(download: u64, upload: u64) -> Result<Self> {
        Ok(Self {
            download: Rate::new(download)?,
            upload: Rate::new(upload)?,
        })
    }
}
