// SPDX-License-Identifier: MPL-2.0

//! Native launcher lifecycle foundation, not a tray executable.
//! The future tray owns one lock and one directly launched daemon process.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;

#[derive(Clone, Copy)]
pub struct ManagementEndpoint {
    pub port: NonZeroU16,
    pub https: bool,
}

impl ManagementEndpoint {
    pub fn address(self) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port.get())
    }

    pub fn url(self) -> String {
        format!(
            "{}://{}/",
            if self.https { "https" } else { "http" },
            self.address()
        )
    }
}

#[cfg(windows)]
mod native {
    use super::ManagementEndpoint;
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::net::TcpListener;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
    const CTRL_BREAK_EVENT: u32 = 1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleCP() -> u32;
        fn AllocConsole() -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut u32,
            size: *mut u32,
            order: i32,
            family: u32,
            class: u32,
            reserved: u32,
        ) -> u32;
    }

    fn owns_listener(pid: u32, endpoint: ManagementEndpoint) -> io::Result<bool> {
        // AF_INET, TCP_TABLE_OWNER_PID_LISTENER. Every IPv4 OWNER_PID row
        // consists of six DWORDs; both address and port are network order.
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let mut size = 0u32;
        let result = unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, 2, 3, 0) };
        if result != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        for _ in 0..3 {
            if size == 0 || size > 16 * 1024 * 1024 {
                return Err(io::Error::other("invalid IPv4 listener table size"));
            }
            let mut words = vec![0u32; (size as usize).div_ceil(4)];
            let result = unsafe { GetExtendedTcpTable(words.as_mut_ptr(), &mut size, 0, 2, 3, 0) };
            if result == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            let count = words[0] as usize;
            if count > (words.len() - 1) / 6 {
                return Err(io::Error::other("invalid IPv4 listener table row count"));
            }
            return Ok(words[1..1 + count * 6].chunks_exact(6).any(|row| {
                row[1] == u32::from_ne_bytes(endpoint.address().ip().octets())
                    && u16::from_be(row[2] as u16) == endpoint.port.get()
                    && row[5] == pid
            }));
        }
        Err(io::Error::other("IPv4 listener table kept changing"))
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Status {
        Stopped,
        Starting,
        Listening,
        Failed,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum StopOutcome {
        AlreadyStopped,
        Graceful,
        Forced,
    }

    pub struct Launcher {
        _instance: File,
        child: Option<Child>,
        endpoint: ManagementEndpoint,
        failed: bool,
    }

    impl Launcher {
        /// The caller supplies the launcher's own per-user private state
        /// directory, separate from the daemon's storage directory.
        pub fn acquire(directory: &Path, endpoint: ManagementEndpoint) -> io::Result<Self> {
            fs::create_dir_all(directory)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(directory.join("launcher.lock"))?;
            if lock.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other("launcher lock is a reparse point"));
            }
            Ok(Self {
                _instance: lock,
                child: None,
                endpoint,
                failed: false,
            })
        }

        /// Never attach to an independently started daemon, even at the
        /// same port. Only this directly spawned process belongs to us.
        pub fn start(
            &mut self,
            executable: &Path,
            storage: &Path,
            config: &Path,
        ) -> io::Result<()> {
            if self.child.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "owned process exists",
                ));
            }
            self.failed = true;
            let executable = executable.canonicalize()?;
            // Fail before starting a second daemon when a listener already
            // occupies the requested address. The ownership check below
            // also covers a competitor binding after this probe.
            drop(TcpListener::bind(self.endpoint.address())?);
            if unsafe { GetConsoleCP() == 0 && AllocConsole() == 0 } {
                return Err(io::Error::last_os_error());
            }
            match Command::new(executable)
                .arg("serve")
                .arg("--storage")
                .arg(storage)
                .arg("--config")
                .arg(config)
                .arg("--http")
                .arg(self.endpoint.address().to_string())
                .creation_flags(CREATE_NEW_PROCESS_GROUP)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    self.failed = false;
                    self.child = Some(child);
                    Ok(())
                }
                Err(error) => {
                    self.failed = true;
                    Err(error)
                }
            }
        }

        /// Report only an owned listener, not an arbitrary HTTP server.
        /// HTTP/TLS readiness remains a separate future tray probe.
        pub fn status(&mut self) -> io::Result<Status> {
            let Some(child) = self.child.as_mut() else {
                return Ok(if self.failed {
                    Status::Failed
                } else {
                    Status::Stopped
                });
            };
            if let Some(exit) = child.try_wait()? {
                self.failed = !exit.success();
                self.child = None;
                return Ok(if self.failed {
                    Status::Failed
                } else {
                    Status::Stopped
                });
            }
            Ok(if owns_listener(child.id(), self.endpoint)? {
                Status::Listening
            } else {
                Status::Starting
            })
        }

        pub fn web_url(&mut self) -> io::Result<Option<String>> {
            Ok((self.status()? == Status::Listening).then(|| self.endpoint.url()))
        }

        pub fn stop(&mut self, timeout: Duration) -> io::Result<StopOutcome> {
            let Some(child) = self.child.as_mut() else {
                return Ok(StopOutcome::AlreadyStopped);
            };
            if child.try_wait()?.is_some() {
                self.child = None;
                return Ok(StopOutcome::AlreadyStopped);
            }
            // Use the owned group created above, not a port lookup or a
            // process-name search. The daemon handler comes from the
            // console shutdown foundation.
            if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) } != 0 {
                let deadline = Instant::now() + timeout;
                loop {
                    if let Some(status) = child.try_wait()? {
                        self.child = None;
                        self.failed = !status.success();
                        return Ok(if status.success() {
                            StopOutcome::Graceful
                        } else {
                            StopOutcome::Forced
                        });
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
            child.kill()?;
            child.wait()?;
            self.child = None;
            self.failed = true;
            Ok(StopOutcome::Forced)
        }
    }

    impl Drop for Launcher {
        fn drop(&mut self) {
            // Do not leave a process we started behind on routine teardown.
            // An externally terminated launcher and process-tree ownership
            // remain separate work (Windows Job objects).
            if self.stop(Duration::from_secs(3)).is_err() {
                if let Some(child) = self.child.as_mut() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }
}
#[cfg(windows)]
pub use native::{Launcher, Status, StopOutcome};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_local_url_preserves_scheme_and_custom_port() {
        let mut endpoint = ManagementEndpoint {
            port: NonZeroU16::new(23456).unwrap(),
            https: false,
        };
        assert_eq!(endpoint.url(), "http://127.0.0.1:23456/");
        endpoint.https = true;
        assert_eq!(endpoint.url(), "https://127.0.0.1:23456/");
    }

    #[cfg(windows)]
    #[test]
    fn owns_only_launched_child_and_releases_instance_lock() {
        use std::fs;
        use std::net::TcpListener;
        use std::path::PathBuf;
        use std::thread;
        use std::time::{Duration, Instant};
        let root = PathBuf::from(std::env::var_os("RUSTLE_LAUNCHER_TEST_ROOT").unwrap());
        let probe = PathBuf::from(std::env::var_os("RUSTLE_LAUNCHER_TEST_PROBE").unwrap());
        let directory = root.join("launcher");
        let storage = root.join("storage");
        fs::create_dir_all(&storage).unwrap();
        let config = root.join("config.json");
        fs::write(&config, "{}").unwrap();

        let independent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = ManagementEndpoint {
            port: NonZeroU16::new(independent.local_addr().unwrap().port()).unwrap(),
            https: true,
        };
        let mut launch = Launcher::acquire(&directory, endpoint).unwrap();
        assert!(Launcher::acquire(&directory, endpoint).is_err());
        assert!(launch.start(&probe, &storage, &config).is_err());
        assert!(launch.web_url().unwrap().is_none());
        assert_eq!(
            launch.stop(Duration::ZERO).unwrap(),
            StopOutcome::AlreadyStopped
        );
        assert!(independent.local_addr().is_ok());
        drop(independent);

        launch.start(&probe, &storage, &config).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while launch.status().unwrap() == Status::Starting && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(launch.status().unwrap(), Status::Listening);
        assert_eq!(launch.web_url().unwrap(), Some(endpoint.url()));
        assert_eq!(
            launch.stop(Duration::from_secs(8)).unwrap(),
            StopOutcome::Graceful
        );
        assert!(storage.join("flushed").is_file());
        assert_eq!(launch.status().unwrap(), Status::Stopped);
        assert!(TcpListener::bind(endpoint.address()).is_ok());
        drop(launch);
        assert!(Launcher::acquire(&directory, endpoint).is_ok());
    }
}
