# Physical macOS / Linux acceptance checklist

English | [简体中文](macos-linux-acceptance.zh-CN.md)

Use this checklist for [issue #91](https://github.com/zhongkechen/rustle-sync/issues/91) and each candidate release. It is a procedure, **not a passing test report**. Record actual results in the table below. Do not mark the issue complete without real cross-host, installed-app and minimum-version evidence.

The [shared E2E matrix](development.md#end-to-end-tests) runs four Rust/Python pairs on Linux and two mixed pairs on macOS, with both peers on the same OS and the LAN fixtures on loopback. The [DMG builder](../packaging/macos/build-dmg.sh) verifies both ARM64 executables, system-library dependencies and signatures, mounts the DMG, then launches a copied app with temporary state and validates pinned self-signed HTTPS readiness, custom ports, live menu controls, auth-required state and SIGTERM shutdown. These checks do not prove transfers between distinct hosts, a physical network change, Finder installation or first launch under Gatekeeper on the oldest supported macOS.

## 1. Prepare two independent hosts

- Use an Apple Silicon Mac in a disposable local account and a separate Linux host (a VM with a genuinely bridged lab interface is acceptable for Linux; record that distinction). Do not use a personal account, production storage, an untrusted public Wi-Fi network or the shared CI runner as the desktop test account.
- Use an isolated, trusted lab LAN with no public port forwarding. Permit only the two lab hosts' sync traffic (selected TCP peer port and, for LAN tests, the shared UDP discovery port). Keep management bound to loopback on both hosts. Do not disable a firewall, Gatekeeper, SIP or system-wide privacy controls.
- Record the exact source commit or release tag, binaries' versions and artifact SHA-256 values, OS version/build (`sw_vers` on Mac, `uname -sr` and `cat /etc/os-release` on Linux), `uname -m`, filesystem/mount options, actual case sensitivity, transport and network topology. Use the [build/install guide](development.md#set-up-a-checkout) or [verified release assets](rustle-sync-daemon.md#standalone-linux-binary-and-systemd). Verify the Python environment meets the supported version/SSL PSK requirements. On the Mac, also test its packaged Rust binary.
- Use a new **empty** share, independent state and fresh keys for every matrix cell or LAN mode. Never copy a live state volume or a share's `.sync/ID` between the hosts. Only synthetic test files may be deleted or renamed.

Run in a fresh terminal on **each** host, with the chosen absolute path to its installed executable (use a Python virtual environment's `bin/rustle-sync` for Python):

```sh
umask 077
LAB="$(mktemp -d "$HOME/rustle-accept.XXXXXX")"
mkdir "$LAB/state" "$LAB/shares" "$LAB/shares/sync" "$LAB/shares/stage"
SHARE="$LAB/shares/sync"
CLI="/absolute/path/to/rustle-sync"
"$CLI" --version
printf '%s\n' "$LAB/shares" "$SHARE"
```

Save the following as `$LAB/config.json` with mode 0600. Replace the directory path with the printed absolute **parent** of the disposable share, using JSON escaping if needed. Replace the listening address with this host's actual lab IPv4 address (the example uses a documentation-only address). Select unused ports; the peer port need not be the same on both hosts. The five-second periodic scan bounds the missing-mount test's scan opportunities.

```json
{
  "directory_root": "/absolute/path/to/rustle-accept.example/shares",
  "listening_address": "192.0.2.10",
  "listening_port": 36481,
  "webui": {"listen": "127.0.0.1:19190"},
  "folder_rescan_interval": 5,
  "lan_discovery": false,
  "lan_discovery_mode": 1,
  "lan_port": 38381,
  "bind_interface": "192.0.2.10",
  "enable_dht": false,
  "enable_utp": false,
  "tunnel_protocols": ["tcp"],
  "use_upnp": false,
  "posix_fs_acl_mode": 0
}
```

Check and start the node; keep it in the foreground to observe startup errors. Run filesystem and local API commands from a second terminal on that host (reuse the same `LAB` and `SHARE` values). For restarts, send Ctrl-C to this process and wait for it to stop, then use the same command and state directory.

```sh
"$CLI" serve --config "$LAB/config.json" --print-config >/dev/null
"$CLI" serve --config "$LAB/config.json" --storage "$LAB/state" --verbose
```

Open `http://127.0.0.1:19190/gui/` locally on each machine. In the Mac UI use **Add Share → Create Share**, select A/B (v2), choose `$SHARE`, disable LAN/DHT/Tracker/Relay, leave Selective sync unchecked, and uncheck Allow non-empty directory (force). In **Keys & Settings**, copy the A key privately to Linux. In the Linux UI use **Add Share → Join with key or link** and choose its own empty `$SHARE`. Set the other host's lab **sync** address under **Known Hosts** on both ends; verify Use known hosts is enabled and leave Selective sync and Allow non-empty directory unchecked. Do not paste a key into a terminal, command line, log, issue or report. See [create/join instructions](rustle-sync-usage.md#create-or-join-a-share).

Inspect the exact local folder ID in `GET /api/v2/folders`; substitute it for `FID` on each host (IDs need not match). The following requests are to the uncredentialed, disposable **loopback** management session only. If using authentication, inspect in the authenticated UI instead. Keep raw responses and daemon logs private.

```sh
API=http://127.0.0.1:19190/api/v2
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/client"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders"
FID=replace_with_this_hosts_folder_id
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/prefs"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/knownhosts"
curl --fail --silent --show-error --noproxy '*' --max-time 5 "$API/folders/$FID/peers"
```

Require the intended address, an authenticated online peer and TCP transport during transfer. A discovered address or idle menu icon alone is not a success. Keep management requests on the host being checked.

## 2. Cross-host transfer and restart matrix

Complete this sequence separately for each Linux/Mac pair: Python/Python, Python/Rust, Rust/Python, Rust/Rust. Both hosts must publish a file and receive exact bytes in every cell. Repeat for D/E/F (read/write D-to-D for plaintext transfers) and G/H (G-to-G) if claiming those formats; never infer their support from A/B. Test B, E or H receiving with read-only keys in separate shares if claiming read-only coverage.

1. On Mac create a multi-piece file, stage it outside the share on the same filesystem, then atomically move it into the share. Create an empty file and a nested ordinary Unicode file. Use the following commands (from the second terminal; `LAB` and `SHARE` point to the disposable directories):

   ```sh
   dd if=/dev/urandom of="$LAB/shares/stage/mac.bin" bs=1048576 count=8
   chmod 0640 "$LAB/shares/stage/mac.bin"
   touch -t 202601010102.03 "$LAB/shares/stage/mac.bin"
   mv "$LAB/shares/stage/mac.bin" "$SHARE/mac.bin"
   mkdir "$SHARE/nested"
   printf 'test UTF-8 bytes\n' > "$SHARE/nested/文件.txt"
   touch "$SHARE/empty"
   ```

2. Allow at most 120 seconds per baseline transfer on an idle lab network. Use the share's Files/Peers tabs to observe progress, then compare each file's SHA-256 on both **actual filesystems**, not just the index/progress counter. Use `shasum -a 256 "$SHARE/mac.bin" "$SHARE/nested/文件.txt" "$SHARE/empty"` on Mac and `sha256sum` with the same file arguments on Linux. Check the empty file has length zero, and that the nested filename is correctly listed. On Mac run `stat -f '%Lp %m' "$SHARE/mac.bin"` and on Linux `stat -c '%a %Y' "$SHARE/mac.bin"`; compare the expected mode 640 (octal) and source epoch mtime on filesystems that support them. Do not require UID/GID equality or grant root: `posix_fs_acl_mode=0`. Record any unsupported metadata separately, not as a pass. If testing named xattrs or ownership, use separate fixtures and the [documented metadata rules](rustle-sync-usage.md#scanning-bandwidth-limits-and-resuming-from-multiple-sources) and [POSIX configuration](rustle-sync-daemon.md#posix-ownership-and-permissions).
3. Repeat from Linux: stage a new 8 MiB file named `linux.bin` and publish it; require Mac's actual file hash to match, including after a replacement staged with different bytes. Check the first Mac payload remains unchanged. Never replace a live file during its initial download in this ordinary baseline.
4. On Linux rename its `linux.bin` to `renamed.bin`. Require Mac's directory listing to show only the new spelling, with the previous hash. Delete `renamed.bin` on Mac (the share is intentionally read/write); require it absent on Linux and `mac.bin` unchanged. Record both operations and distinguish a local archive from live files.
5. Stop **only Mac**, stage and publish a new `offline.bin` on Linux, then restart Mac with its unchanged state. Require the new hash, same registered folder and peer identity, and no resurrection of the deleted path. Repeat with Linux stopped and a new Mac payload. Check complete expected live file listings (excluding `.sync` internals), preserved hashes and deletion state after a further rescan and restart of both processes.

If any wait expires, record the failing phase, elapsed time, current local/remote bytes and sanitized diagnostics. Do not manually copy the missing file, reset storage, change timeout or silently switch routes to make the cell pass.

## 3. Native names, removable media and safe recovery

Use separate disposable shares and volumes. Run the relevant direction with each target backend; record the actual volume behavior rather than assuming APFS or Linux is always case-sensitive. Disk Utility can create empty test disk images using APFS (Case-sensitive) and ordinary APFS; unmount each image before removing it. Do not format, force-unmount or modify any existing user disk.

- On a known case-sensitive Linux source (probe two case variants in an unshared test directory first), publish `README.md` and wait for the Mac to receive it. Publish distinct bytes as `Readme.md` and an unrelated normal file. On a case-sensitive destination both independent names and hashes must arrive. On an insensitive destination expect an equivalent-name conflict, preservation of the first file's exact bytes and both source versions, and continued transfer of the unrelated file. Rename the second source to `other.md`, rescan, and require both exact files plus recovery. Case-only rename `foo.txt` to `Foo.txt` then restart; inspect actual directory-entry spelling (e.g. `ls -1a "$SHARE"`), not just path existence, which aliases on an insensitive volume.
- On a spare removable disk or mounted disposable disk image, register the actual share below its root, with state on a separate fixed volume. Configure `directory_root` at a stable test-only parent containing the mountpoint, not at the disappearing share root; for default macOS removable mounts use `/Volumes` only with other user volumes disconnected. Let a read-only peer receive `keep.bin` and compare its hash. While the writable owner daemon remains running, normally eject/unmount the removable volume, leaving the share path absent or an empty mountpoint. Never force unmount an in-use volume; record a blocked test. Keep the peer online. Require a root identity/missing-mount diagnostic, inspect through at least two scan intervals and a restart while unavailable, and verify the peer's file, hash and live listing remain unchanged (no signed deletion). Do not treat an unmount that did not actually occur as a pass.
- Remount the **same** volume at the intended path with the original directory and the original `.sync/ID`. Independently verify the original contents. For persistent identity-aware APFS (and supported ext4/XFS/Btrfs on Linux), a mere device-number change should recover without re-registering. For unsupported identities or an older registration that cannot prove continuity, record the safe refusal. Only after verifying the original data, follow [explicit disconnect/reconnect](rustle-sync-usage.md#check-status-pause-and-resume) to that directory if needed; record manual recovery separately from automatic recovery. Never copy the ID into a new empty directory. Require the share error clears, original bytes remain, and a new genuine update reaches the peer.
- Test UI **Disconnect** on an independent disposable share and verify existing files are preserved, including after restarting the daemon; reconnect to the **same verified** directory and require both local and peer bytes and a new update. Do not use Disconnect to mask a missing-mount failure.
- Record filesystem capabilities on exFAT and other removable media. If safe atomic installation is unsupported, require refusal and no partial/overwritten local files; this is a safe-refusal pass, not successful full synchronization. Repeat supported copy/replace/check/restart on native filesystem media. Distinguish physical removable-disk evidence from disk-image and synthetic identity tests.

## 4. Real LAN discovery and network change

Run on the same isolated LAN, separate from the direct route test, with **fresh** state/keys on both hosts so previous sessions cannot supply a live connection or address. Keep `use_upnp`, DHT, Tracker, Relay and uTP disabled. No known hosts or Hub config on either side; verify the known-host list is empty. Set both configs' `lan_discovery: true`, same unused `lan_port: 38381`, and their own actual IPv4 interface addresses in `bind_interface`. Keep TCP enabled. Create/join A/B with LAN enabled and the other mechanisms off. Do not add a known host as a fallback.

- First set `lan_discovery_mode: 1` (IPv4 multicast only with an IPv4 bind). Check exact file delivery in both directions, authenticated TCP sessions with the other lab host, and the absence of alternate discovery routes. Repeat in fresh state with `lan_discovery_mode: 2` (IPv4 broadcast only) where both hosts/interfaces support it. Record actual family and observed destination (multicast group or subnet broadcast). If the network or platform blocks the mode, mark it failed/blocked, not passed because another mode works. With lab permission, `tcpdump -n -q -i LAB_INTERFACE 'udp port 38381'` can display address-only packet summaries to corroborate the isolated route; do not collect raw captures or payloads, or run this on a non-lab interface.
- On a new LAN-only row, put the Mac to sleep after initial sync, publish a new file on Linux, wake the Mac without daemon restart and verify exact bytes and peer reconnection. Record sleep duration, whether the OS resumed the process, and time to convergence.
- For an actual network-address change, prepare the separate row **before** startup with `bind_interface` set to the lab NIC name (not a fixed address) and `listening_address: "0.0.0.0"` only on the isolated lab with peer-specific firewall access; management stays on loopback. Change to another isolated subnet or lab access point with both hosts reachable there. Verify new data and observed new peer addresses without daemon restart or adding known hosts. Record actual IPv4/IPv6 route; do not claim one family from the mode alone with a name bind. If the platform requires restart, record the live failure and any separate restart recovery, rather than calling the latter a live-recovery pass.

## 5. Install and exercise the actual DMG

Use a clean disposable Mac account with no Rust/Python/Homebrew toolchain requirement for the app, no existing Rustle service/state and no sign-in launch agent. Retain a separate Linux peer on the lab LAN.

1. Download the candidate DMG and its matching checksum from the release page. In the download directory use `shasum -a 256 -c ACTUAL_FILENAME.dmg.sha256`. Use the real downloaded filename, not the placeholder. Open the DMG in Finder, drag the app to Applications, eject the DMG, and verify the app was installed (do not run it from the mount). Verify the bundle:

   ```sh
   APP="/Applications/Rustle Sync.app"
   codesign --verify --deep --strict --verbose=2 "$APP"
   file "$APP/Contents/MacOS/RustleSync" "$APP/Contents/MacOS/rustle-sync"
   "$APP/Contents/MacOS/rustle-sync" --version
   spctl --assess --type execute --verbose=2 "$APP"
   ```

   Record the exact artifact version and Gatekeeper result. A valid ad-hoc signature is not Developer ID or notarization. For the signed-release acceptance (#85), use the genuine Developer ID signed/notarized artifact downloaded with normal quarantine intact. Require normal Finder first launch and Gatekeeper acceptance; no security override or removing the quarantine attribute. If the artifact is ad-hoc only, record signed first-launch as blocked, and follow the project's [documented download guidance](../README.md#macos-app-apple-silicon--m-series-only) for testing that artifact if explicitly trusted. Do not change global security settings.
2. Launch from Finder. Expect one menu item and daemon, with the Web UI on the default loopback port 8888, app state at `~/Library/Application Support/Rustle Sync` and log at `~/Library/Logs/Rustle Sync/daemon.log`. Check **Open Web UI**, **Status & Diagnostics**, **Shares**, **Open Storage Folder** and **View Daemon Log**. Do not rely only on status text. Confirm the browser's URL/management response is the expected daemon and launch a second time to verify no duplicate daemon. Record observed process count and state.
3. Before creating the test share, open the app's storage folder through the menu. Configure its generated `config.json` with the same isolated-lab JSON as section 1 (replace the share parent and local IP), but choose non-default free peer port 39181 and loopback management port 19190, both different from the defaults. Validate with the embedded CLI's `serve --config ... --print-config` and **Restart Daemon**. Use **Open Web UI** to confirm the menu opens **exactly** `http://127.0.0.1:19190/gui/` and no app daemon listens on the old port. Inspect its TCP listeners locally using `lsof -nP -iTCP:19190 -sTCP:LISTEN` and port 39181; management must stay on loopback.
4. Use the installed app Web UI to create a new A/B share in the test directory and Linux to join via the app's new peer port. Transfer one synthetic file each way and compare hashes. Exercise global **Pause Sync** / **Resume Sync**, and the Shares submenu's **Rescan**; while paused write a new file on the other host and ensure it remains absent until resumed. Check the Web UI sees the corresponding pause state. For auth-required behavior verify menu native controls are unavailable and the authenticated Web UI still works if credentials are configured in the test config; do not disable authentication to make it pass.
5. Record shares and files, select **Restart Daemon**, and verify registrations, hashes and another transfer. Select **Quit Rustle Sync**; verify this app's daemon and management listener stop and files remain. Relaunch from Finder, require restored identity and share, exact hashes, and new transfer. Leave Launch at Login off (or disable the app's test-only launch agent using its menu before quitting if that option was tested).
6. Record system permission prompts and grant only the required access for disposable files and the lab (Local Network, Files & Folders). If access is refused, check the diagnostic and no destructive propagation; restore access in the normal macOS settings and verify recovery. Do not grant broad permissions or Full Disk Access solely for a basic test.
7. Run the installed-app sequence on the oldest system advertised by the app (`LSMinimumSystemVersion` in [Info.plist.template](../packaging/macos/Info.plist.template), currently macOS 11.0) as well as the current target OS. A build flag or CI on macOS 15 is not evidence of successful first launch on 11.0. If the minimum hardware/OS is unavailable or unsupported by dependencies, mark it blocked or failed and propose a support-statement change based on actual evidence; do not change the target version just to claim success.

## 6. Record evidence and clean up

Use one record per scenario and per backend/OS/direction, with status `PASS`, `FAIL`, `BLOCKED` or `NOT RUN`. Include UTC timestamp, commit/tag and archive hash in the private test record. Record elapsed time, expected/observed file hashes, names, modes/mtime, discovery/actual transport, restart/remount behavior and exact first unmet assertion (sanitized). Do not publish actual addresses, keys, invitation links, peer IDs, volume IDs, local account names, raw logs, or packet payloads. Retain minimal redacted evidence and synthetic file digests. A blocked test requires a reason and next verification step; it is not a pass.

| Scenario | Linux backend / host / filesystem | Mac backend / OS build / filesystem | Direction / route | Expected and observed checks | Status |
| --- | --- | --- | --- | --- | --- |
| A/B Python/Python | — | — | both | hashes, names, metadata, restart | NOT RUN |
| A/B Python/Rust | — | — | both | same checks | NOT RUN |
| A/B Rust/Python | — | — | both | same checks | NOT RUN |
| A/B Rust/Rust | — | — | both | same checks | NOT RUN |
| Case-sensitive / insensitive (separate rows) | — | — | Linux → Mac | distinct files or safe refusal/recovery, case-only rename | NOT RUN |
| Native removable disk / image (separate rows) | — | — | owner → reader | missing mount, restart, restored root, real update | NOT RUN |
| Explicit disconnect/reconnect | — | — | both | preserved data, resumed transfer | NOT RUN |
| LAN multicast / broadcast (separate rows) | — | — | both | isolated discovery, exact file | NOT RUN |
| Sleep/wake / network change (separate rows) | — | — | both | live reconnect, new file | NOT RUN |
| Installed DMG / oldest OS (separate rows) | — | — | both | Gatekeeper, UI, ports, pause/resume, restart, quit, hashes | NOT RUN |

Stop both test clients, confirm their own listeners are gone, eject test images/removable media normally, and delete only the specifically identified disposable test workspace if no further diagnosis is needed. Keep credentials/state isolated; do not reuse a test share or change the user's real profile or system security settings.
