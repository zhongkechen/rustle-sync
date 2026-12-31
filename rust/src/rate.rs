// SPDX-License-Identifier: MPL-2.0

use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex, RwLock, RwLockReadGuard,
};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Result};

const SPEED_BUCKETS: u128 = 4;
const SPEED_BUCKET_MS: u128 = 250;

struct TransferSpeed {
    start: Instant,
    buckets: VecDeque<(u128, u64)>,
    session_buckets: VecDeque<(u128, u64)>,
    total: u64,
    baseline: u64,
    peak: u64,
}

impl TransferSpeed {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            buckets: VecDeque::new(),
            session_buckets: VecDeque::new(),
            total: 0,
            baseline: 0,
            peak: 0,
        }
    }

    fn bucket(&self) -> u128 {
        self.start.elapsed().as_millis() / SPEED_BUCKET_MS
    }

    fn prune(&mut self, bucket: u128) {
        while self
            .buckets
            .front()
            .is_some_and(|(old, _)| bucket - old >= SPEED_BUCKETS)
        {
            self.buckets.pop_front();
        }
    }

    fn record(&mut self, bucket: u128, bytes: usize) {
        self.total = self.total.saturating_add(bytes as u64);
        for samples in [&mut self.buckets, &mut self.session_buckets] {
            while samples
                .front()
                .is_some_and(|(old, _)| bucket - old >= SPEED_BUCKETS)
            {
                samples.pop_front();
            }
            if let Some((last, total)) = samples.back_mut() {
                if *last == bucket {
                    *total = total.saturating_add(bytes as u64);
                    continue;
                }
            }
            samples.push_back((bucket, bytes as u64));
        }
        self.peak = self.peak.max(
            self.session_buckets
                .iter()
                .fold(0u64, |sum, (_, n)| sum.saturating_add(*n)),
        );
    }

    fn speed(&mut self, bucket: u128) -> u64 {
        self.prune(bucket);
        self.buckets
            .iter()
            .fold(0u64, |total, (_, bytes)| total.saturating_add(*bytes))
    }
}

pub(crate) struct Rate {
    bytes_per_second: AtomicU64,
    enabled: AtomicBool,
    reserved_until: Mutex<Instant>,
    speed: Mutex<TransferSpeed>,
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
            speed: Mutex::new(TransferSpeed::new()),
        })
    }

    pub(crate) fn record(&self, bytes: usize) {
        if bytes != 0 {
            let mut speed = self.speed.lock().unwrap();
            let bucket = speed.bucket();
            speed.record(bucket, bytes);
        }
    }

    /// Integer content bytes per second across the four latest quarters.
    pub(crate) fn speed(&self) -> u64 {
        let mut speed = self.speed.lock().unwrap();
        let bucket = speed.bucket();
        speed.speed(bucket)
    }

    pub(crate) fn statistics(&self, reset: bool) -> (u64, u64, u64) {
        let mut speed = self.speed.lock().unwrap();
        if reset {
            speed.baseline = speed.total;
            speed.peak = 0;
            speed.session_buckets.clear();
        }
        (speed.peak, speed.total - speed.baseline, speed.total)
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
        ensure!(active() && self.enabled(), "transfer direction is paused");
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
        ensure!(active() && self.enabled(), "transfer rate wait interrupted");
        Ok(())
    }
}

pub(crate) struct Rates {
    pub(crate) download: Rate,
    pub(crate) upload: Rate,
    // Only local durable download commits take a shared guard; no socket
    // read, rate wait, data assembly or file fsync before commit holds it.
    download_commits: RwLock<()>,
}

impl Rates {
    pub(crate) fn new(download: u64, upload: u64) -> Result<Self> {
        Ok(Self {
            download: Rate::new(download)?,
            upload: Rate::new(upload)?,
            download_commits: RwLock::new(()),
        })
    }

    /// Serialize pause acknowledgement with publishing verified download
    /// progress and installing a completed file. Existing commits may finish
    /// before this returns; a later commit must see the new policy.
    pub(crate) fn apply_policy(
        &self,
        paused: &AtomicBool,
        manual: bool,
        download: i64,
        upload: i64,
    ) {
        let _commits = self.download_commits.write().unwrap();
        self.download.update(download);
        self.upload.update(upload);
        paused.store(manual || download == 0 && upload == 0, Ordering::Release);
    }

    pub(crate) fn download_commit(&self, paused: &AtomicBool) -> Result<RwLockReadGuard<'_, ()>> {
        let guard = self.download_commits.read().unwrap();
        ensure!(
            !paused.load(Ordering::Acquire) && self.download.enabled(),
            "download commit interrupted"
        );
        Ok(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};

    #[test]
    fn content_rates_are_bounded_non_destructive_and_expire() {
        let rate = Rate::new(512).unwrap();
        assert_eq!(rate.speed(), 0);
        let mut speed = TransferSpeed::new();
        speed.record(0, 300);
        speed.record(0, 700);
        assert_eq!(speed.speed(0), 1000);
        assert_eq!(speed.speed(0), 1000);
        speed.record(1, 500);
        assert_eq!(speed.speed(1), 1500);
        assert_eq!(speed.speed(4), 500);
        assert_eq!(speed.speed(5), 0);
        for bucket in 6..106 {
            speed.record(bucket, 10);
        }
        assert_eq!(speed.speed(105), 40);
        assert!(speed.buckets.len() <= 4);
    }

    #[test]
    fn session_reset_preserves_total_and_live_speed() {
        let rate = Rate::new(0).unwrap();
        // Fix sample buckets directly so the test is independent of wall time.
        {
            let mut speed = rate.speed.lock().unwrap();
            speed.record(0, 100);
            speed.record(1, 200);
        }
        assert_eq!(rate.statistics(false), (300, 300, 300));
        assert_eq!(rate.statistics(true), (0, 0, 300));
        {
            let mut speed = rate.speed.lock().unwrap();
            assert_eq!(speed.speed(1), 300);
            speed.record(1, 50);
            assert_eq!(speed.speed(1), 350);
            assert_eq!(speed.speed(5), 0);
        }
        assert_eq!(rate.statistics(false), (50, 50, 350));
    }

    #[test]
    fn unlimited_rate_rechecks_interruption() -> Result<()> {
        let rate = Rate::new(0)?;
        assert!(rate.wait(1, || false).is_err());
        assert!(rate.wait(1, || true).is_ok());
        Ok(())
    }

    #[test]
    fn pause_acknowledgement_serializes_download_commits() -> Result<()> {
        let rates = Arc::new(Rates::new(0, 0)?);
        let paused = Arc::new(AtomicBool::new(false));
        let guard = rates.download_commit(&paused)?;
        let (starting, started) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        let worker_rates = rates.clone();
        let worker_paused = paused.clone();
        let worker = thread::spawn(move || {
            starting.send(()).unwrap();
            worker_rates.apply_policy(&worker_paused, true, -1, -1);
            done.send(()).unwrap();
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        // The write guard must not report pause until the prior local commit
        // has released its reader guard.
        assert!(finished.recv_timeout(Duration::from_millis(50)).is_err());
        assert!(!paused.load(Ordering::Acquire));
        drop(guard);
        finished.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert!(rates.download_commit(&paused).is_err());
        rates.apply_policy(&paused, false, 0, -1);
        assert!(rates.download_commit(&paused).is_err());
        rates.apply_policy(&paused, false, -1, -1);
        assert!(rates.download_commit(&paused).is_ok());
        Ok(())
    }
}
