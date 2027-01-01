// SPDX-License-Identifier: MPL-2.0

//! Cumulative process and filesystem metrics for the Windows port.
//! Windows process I/O transfer counts include cached file, network and device I/O,
//! not only physical disk traffic. The Web API reports bytes per second.

pub(crate) fn counter_rate(new: Option<u64>, old: Option<u64>, elapsed: f64) -> Option<f64> {
    new.zip(old)
        .map(|(new, old)| new.saturating_sub(old) as f64 / elapsed.max(0.001))
}

pub(crate) fn cpu_percent(new: Option<f64>, old: Option<f64>, elapsed: f64) -> Option<f64> {
    new.zip(old)
        .map(|(new, old)| 100.0 * (new - old).max(0.0) / elapsed.max(0.001))
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    type Handle = *mut c_void;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn ticks(&self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetProcessIoCounters(process: Handle, counters: *mut IoCounters) -> i32;
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_available: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }

    pub(crate) fn process_cpu_seconds() -> Option<f64> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: a current-process pseudohandle never needs to be closed;
        // all four output buffers match FILETIME and live through the call.
        let status = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        (status != 0).then(|| {
            // FILETIME is measured in 100 ns intervals.
            (kernel.ticks() as f64 + user.ticks() as f64) / 10_000_000.0
        })
    }

    pub(crate) fn process_disk_io() -> (Option<u64>, Option<u64>) {
        let mut counters = IoCounters::default();
        // SAFETY: the pseudohandle is valid and the writable buffer has
        // the documented IO_COUNTERS layout.
        if unsafe { GetProcessIoCounters(GetCurrentProcess(), &mut counters) } != 0 {
            (
                Some(counters.read_transfer_count),
                Some(counters.write_transfer_count),
            )
        } else {
            (None, None)
        }
    }

    /// Capacity available to the current process, respecting disk quotas.
    /// Returns (total, used, free), in bytes.
    pub(crate) fn disk_capacity(path: &Path) -> Option<(u64, u64, u64)> {
        if !path.is_dir() {
            return None;
        }
        let mut directory: Vec<u16> = path.as_os_str().encode_wide().collect();
        if directory.contains(&0) {
            return None;
        }
        directory.push(0);
        let mut free = 0u64;
        let mut total = 0u64;
        // SAFETY: directory is a NUL-terminated UTF-16 path, outputs are
        // aligned u64 buffers. We don't need total free bytes for all users.
        if unsafe {
            GetDiskFreeSpaceExW(
                directory.as_ptr(),
                &mut free,
                &mut total,
                std::ptr::null_mut(),
            )
        } != 0
        {
            // Under quotas total and available free describe the caller,
            // rather than mixing caller capacity with volume-wide free bytes.
            Some((total, total.saturating_sub(free), free))
        } else {
            None
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::{disk_capacity, process_cpu_seconds, process_disk_io};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_rates_clamp_and_require_two_available_samples() {
        assert_eq!(counter_rate(Some(4096), Some(1024), 2.0), Some(1536.0));
        assert_eq!(counter_rate(Some(1), Some(2), 2.0), Some(0.0));
        assert_eq!(counter_rate(Some(25), None, 2.0), None);
        assert_eq!(counter_rate(None, Some(25), 2.0), None);
        assert_eq!(cpu_percent(Some(4.0), Some(1.0), 2.0), Some(150.0));
        assert_eq!(cpu_percent(Some(1.0), Some(2.0), 2.0), Some(0.0));
        assert_eq!(cpu_percent(Some(1.0), None, 2.0), None);
        assert_eq!(cpu_percent(None, Some(1.0), 2.0), None);
        assert_eq!(counter_rate(Some(1), Some(0), 0.0), Some(1000.0));
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_process_metrics() {
        use std::fs::OpenOptions;
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::time::{Duration, Instant};
        // RUNNER_TEMP is expected to exist, even under a restricted test
        // account. A per-process ASCII parent avoids interfering with peers.
        let directory = std::env::temp_dir().join(format!(
            "rustle-diagnostic-{}-\u{6587}\u{4ef6}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        struct RemoveDir(std::path::PathBuf);
        impl Drop for RemoveDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = RemoveDir(directory.clone());
        let (total, used, available) = disk_capacity(&directory).unwrap();
        assert!(total > 0 && total == used + available);
        assert_eq!(disk_capacity(&directory.join("missing")), None);
        let cpu = process_cpu_seconds().unwrap();
        let (read, written) = process_disk_io();
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(directory.join("fixture"))
            .unwrap();
        const SIZE: usize = 256 * 1024;
        file.write_all(&vec![91; SIZE]).unwrap();
        file.sync_all().unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut content = Vec::new();
        file.read_to_end(&mut content).unwrap();
        assert_eq!(content, vec![91; SIZE]);
        let (new_read, new_written) = process_disk_io();
        assert!(new_read.unwrap() >= read.unwrap() + SIZE as u64);
        assert!(new_written.unwrap() >= written.unwrap() + SIZE as u64);
        let start = Instant::now();
        let mut value = 7u64;
        while start.elapsed() < Duration::from_millis(300) {
            for _ in 0..1000 {
                value = std::hint::black_box(value.wrapping_mul(17).wrapping_add(3));
            }
        }
        assert!(process_cpu_seconds().unwrap() > cpu);
        println!(
            "Windows native diagnostic probe: CPU advanced; read/write deltas >= {SIZE}; capacity consistent"
        );
    }
}
