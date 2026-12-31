# Rustle Sync standalone Linux package

Linux x86_64 and aarch64, glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+); use a Linux 5.15 or newer kernel as the documented support baseline. It does not support musl or glibc 2.34 (e.g. RHEL/Rocky 9). No separate Rust, OpenSSL or SQLite libraries, Web UI assets, or schema files are needed. The executable is stripped; system glibc/loader are still required.

Verify the downloaded archive alongside its checksum using `sha256sum -c rustle-sync-<version>-linux-<arch>.tar.gz.sha256`, then extract with `tar -xzf rustle-sync-<version>-linux-<arch>.tar.gz`. Replace placeholders with actual filename components.

Run `./rustle-sync serve --storage ./state --listen 127.0.0.1:36481 --http 127.0.0.1:8888`, and open http://127.0.0.1:8888/gui/.

The included reference `rustle-sync.service` runs under a dedicated non-root service account and keeps the Web UI on loopback. Before enabling it, install the verified executable at `/usr/local/bin/rustle-sync`, create a system user/group named `rustle-sync`, and create a root-managed `/etc/rustle-sync/config.json` readable by that account (for example mode 0640). Set `directory_root` to a dedicated, writable data directory outside home directories, e.g. `/srv/rustle-sync`, and grant only the required permissions to that service account. Example config: `{"directory_root":"/srv/rustle-sync","listening_address":"127.0.0.1","listening_port":36481,"webui":{"listen":"127.0.0.1:8888"}}`. Change the sync listener if remote peers are needed; keep management on loopback. Install the unit at `/etc/systemd/system/rustle-sync.service`, review it, then use `systemctl daemon-reload` and `systemctl enable --now rustle-sync.service` as administrator. The state directory is created and managed by systemd.

For source builds run `bash packaging/linux/build-tarball.sh` on native Ubuntu 22.04 with stable Rust, C toolchain, pkg-config, libssl-dev and binutils. The archive timestamps/ownership and compression headers are normalized for deterministic packaging of a given binary; compiler and dependency versions can affect the binary itself.
