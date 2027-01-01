# Use a running Rustle Sync node

English | [简体中文](rustle-sync-usage.zh-CN.md)

Open the Web UI at `http://127.0.0.1:8888/gui/` on the machine where the daemon runs. If you configured remote management, use the [address or SSH tunnel from the deployment guide](rustle-sync-daemon.md#choose-how-peers-connect). The local path you choose in the UI is on the **daemon's machine**, not necessarily the computer running your browser.

The Web UI supports 10 languages (English, Simplified Chinese, Traditional Chinese, Spanish, French, German, Portuguese, Italian, Japanese, and Korean). It follows your browser language by default, and you can switch languages from the selector in the top bar.

## Create or join a share

1. On the first node, select **+ Add Share → Create Share**. New shares default to D/E/F: use D for read/write, E for read-only, and F only for a ciphertext replica. Select G/H (v4) or A/B (v2) explicitly if needed. M identity keys are created only in the linked-device workflow, not from this form. Enter an absolute local path. Use an empty directory for the first test, and uncheck **Allow a non-empty directory** unless you intentionally want to share existing files.
2. Open the new share's **Keys & Settings**. Give the other node a **read-only key** if it only needs to receive. Use a read/write key only if that node should also be able to publish changes and deletions. If you set up a [share-link landing page](rustle-sync-hub.md#self-host-the-share-link-landing-page), you can create a link instead.
3. On the receiving node, select **+ Add Share → Join by key or link**, paste it, and set a different absolute directory on that node. Keep LAN discovery enabled for a local network, or enter a reachable peer's **sync** address under **Known Hosts**. To use a configured Hub, explicitly enable Tracker and Relay in the form or share preferences.
4. Write one test file on the first node. Open the share's **Peers** and **Files** tabs to check the connection and whether the file has been indexed and downloaded. For a read/write share, test a change in the other direction before relying on it.

In a share’s **Files** tab, use the arrows to expand or collapse folders. Hover over a name to see its full relative path. Search matches the full path and shows the matching entries with their parent folders. Clearing search restores your previous view. Browsing the tree does not select or download files.

## Advanced sharing

Use advanced sharing to approve members individually, change one member’s permissions, or revoke their access. An invitation lets the recipient request access; it does not grant access to files. In the Web UI top bar, open **Advanced Shares**. Members connect to the owner over TCP. Enter an address or leave it blank to discover the owner over LAN or a self-hosted Tracker configured on both nodes. Discovery does not grant access. Use **Refresh Status** to check for new requests or approval.

1. As owner, create the share and send the invitation. If the member needs a direct address, also send the reachable **sync address** (host and TCP port, not the Web UI address).
2. As member, join with the invitation, specify an empty directory on the daemon’s host, and wait for approval.
3. As owner, list pending requests and approve the member as read-only (`read`) or read/write (`write`). Choose **Deny** to decline a pending request without granting access. The applicant sees **Denied**. You can change or revoke an approved member’s permission later.

Limited-use invitations consume a use when the owner registers a new applicant identity. Reconnecting with the same pending request does not consume another use. Once the limit is exhausted, a new applicant cannot register a request or receive access; a local pending or connecting state alone does not establish that the owner received the request. Check the owner's pending requests and remaining uses, and generate a new invitation if needed. In verbose owner logs, `Advanced invitation exhausted` distinguishes this rejection from expiry without logging invitation or applicant identifiers.

### Advanced sharing management API

All routes below are under `/api/v2` and require the daemon’s management authentication.

| Operation | Method and path | Request fields |
| --- | --- | --- |
| Create a share as owner | `POST /advanced` | `path` |
| Create an invitation | `POST /advanced/{id}/invites` | Optional `ttl` in seconds (default 24 hours, maximum 7 days) and optional `max_uses` (1–4096). Returns the link, invitation ID, expiry, and remaining uses when a use limit is set |
| List active invitations | `GET /advanced/{id}/invites` | Returns invitation IDs and expiry times, plus remaining uses when a use limit is set. Does not return links or protocol routing identifiers |
| Revoke an invitation | `DELETE /advanced/{id}/invites/{invite_id}` | Does not change access for already approved members |
| Join using an invitation | `POST /advanced` | `path` to an empty directory, `invite`; optional `address` (owner’s TCP sync address), `searchlan`, `usetracker` |
| List local advanced shares | `GET /advanced` | Returns shares and their roles, including pending joins |
| List approved members | `GET /advanced/{id}/members` | Owner only; returns member names, IDs, and current permissions |
| Get a share's role | `GET /advanced/{id}` | Returns `owner`, `pending`, `denied`, `read`, `write`, or `revoked` in `role` |
| List requests | `GET /advanced/{id}/requests` | Returns request IDs in `requests` |
| Approve, deny, or change membership | `POST /advanced/{id}/members` | `member` ID, `action` of `approve`, `deny`, `role`, or `revoke`, and `role` of `read` or `write` for approval and role changes |

For authenticated legacy `/gui/?action=...` sessions, `getpendingrequests` lists outstanding requests across locally owned advanced shares. Each row carries the local folder ID in `id` and the applicant’s member ID in `user_identity.fingerprint`, along with `user_identity.username`. Pass these IDs as `folderid` and `fingerprint` to `setrequeststatus`: `status=1` denies, `2` grants read access, and `3` grants write access. For an approved member, `setuserpermission` accepts `folderid`, `userid` (the member ID), and `access=1/2/3` to revoke, grant read access, or grant write access. These actions use the same persisted state and permission checks as the REST API. Rustle’s enrollment does not record a requested access level; the owner must select one explicitly. Owner transfer and the legacy invitation creation/join actions are not supported by these endpoints. Continue using the REST routes above to create and join invitations.

Expired or revoked invitations can no longer be used to join. A use-limited invitation stops accepting new applicants after the configured number of distinct requests; an applicant that already submitted a request can still retrieve approval or denial. After upgrading, reissue any old invitations without an expiration time and any development-build invitations without a management ID. The invitation link format is unchanged. Approved members do not need to rejoin. Each share can have up to 256 active invitations and 256 pending requests; the stored membership table is limited to 4,096 identities. Rustle applicants prove possession of their identity keys on the invitation tunnel. A revoked member can learn that access ended, but the invitation stream does not return the current membership list.

When interoperating with Resilio Sync 3.1.3, set each peer’s TCP sync address as a known host on the other. If that client still shows pending after approval, restart it without clearing its state so it can retrieve the access certificate. The daemon persists the share identity and grants. See the [E2E adapter guide](development.md#advanced-membership-actions).

Advanced shares use a root certificate, an access certificate for each approved identity, and a signed access control list (ACL). The invitation grants permission to request access. Once the owner approves the request, the member checks that the root matches the invitation and that the access certificate matches the member's keys. The peers use mutual TLS for file transfers and reconcile their signed ACLs before processing manifests. A manifest requires a valid signature and a matching write grant.

## Automatically add folders on linked devices

When automatic sync is enabled for My Devices, a linked folder gets a new directory inside the device's default folder location. An existing directory is never reused: Rustle Sync tries a numbered suffix instead. If the default location lies inside another share, the new share stays disconnected until you choose a separate location.

## Remove a folder from My Devices

On devices linked by the same M key, open the folder’s settings and choose **Remove from My Devices**. This removes the folder from the sync list and stops syncing it on those devices. An offline device applies the removal after it reconnects. Already downloaded files stay in place. To stop syncing only on this device, choose **Disconnect Share** instead.

The equivalent management operation is `DELETE /api/v2/folders/{id}?fromalldevices=true`. Start a new share with a new key if you want to share the folder again across the same linked devices.

## Choose what each node keeps

- A/B and G/H are standard share families. For an encrypted D/E/F share, D allows reading and writing, E allows reading and decryption, and F stores and forwards ciphertext without decryption. Use F for a host that should not have plaintext access. The M key links your own devices; do not send it as a folder invitation.

**F replica filename limits:** Existing D/E/F encrypts each pathname component using padded AES-CBC and uppercase Base32, with an additional 8-byte prefix on the root component. On a volume reporting `NAME_MAX=255`, both root and nested plaintext names must be at most 143 bytes (not characters) to fit their ciphertext names. A 144-byte root name becomes 269 bytes; a nested one becomes 256 bytes. D/E peers can still sync these valid plaintext names. The F peer reports the destination limit and retains the signed entry without claiming the missing bytes are backed up. Unrelated compatible files continue syncing. Rename the incompatible name on a D peer to allow full replication and recovery; offline decrypt refuses an incomplete replica instead of exporting a partial result. The check uses the share root volume’s reported per-component limit, not an overall path-length guarantee. A reversible alternate on-disk mapping would require versioned storage/recovery support across clients; arbitrarily shortening or splitting ciphertext names would break existing recovery and interoperability.
- To download only selected files, enable **Selective sync** when adding the share, then use the **Files** tab to download what you need. Removing a local copy through selective sync is different from deleting the shared file in the filesystem. With a read/write share, an ordinary deletion can propagate to other devices.

For management API clients, `PATCH /api/v2/folders/{id}/files/{fileId}` with `{"download":false}` evicts only the local copy. Deselecting a directory evicts its unchanged downloaded regular descendants, retains the directory and signed versions, and leaves locally modified or ignored files untouched. Explicitly adding `"remove":true` publishes a signed deletion to other devices instead. The latter requires a writable selective share and a complete, unchanged local regular file; directories, placeholders, incomplete files and read-only shares are rejected. A successful request returns `{"id":fileId,"removed":true}` after saving the deletion record, so the file no longer appears in the live list. The legacy `setfilemode` action with `selected=false&removefromall=true` follows the same deletion rules.

In the share details under **Preferences**, toggle **Selective sync** and save to change the sync mode of a connected share (except ciphertext-only F shares). Enabling it keeps already downloaded files selected without evicting them; disabling it allows all available files to download. **Show .rsls placeholders (placeholder files only)** controls only the placeholder files; it does not turn selective sync on or off. API clients can change the mode with `PATCH /api/v2/folders/{id}`, setting `{"synclevel":1}` for selective or `{"synclevel":2}` for full sync.

After clearing local copies, selecting a nested file downloads that file only, even if its parent folder was excluded. Other files in that folder stay remote-only until selected.

### Show placeholders for selective downloads

For a selective share, open its **Preferences** in the Web UI, enable **Show .rsls placeholders (placeholder files only)**, and save. A remote file such as `reports/budget.pdf` that is not on this device appears next to its intended location as `reports/budget.pdf.rsls`. Select **Download** in the Web UI to get the real file. With the macOS menu bar app (`Rustle Sync.app`), opening a `.rsls` placeholder opens the share view in the Web UI so you can request the download (it does not automatically download the file); on Linux or outside the macOS app, opening the placeholder only shows instructions. The placeholder disappears after download and returns if you remove the local copy through selective sync. Deleting the placeholder by hand neither deletes the shared file nor cancels its download; Rustle Sync recreates it while the real file is absent. The extension does not imply compatibility with other clients’ placeholders.

This setting is off by default and applies only to selective, non-ciphertext shares. Managed placeholders are not synced, do not replace existing files, and are removed when you disable the setting or unlink the share. A same-name local file or an unwritable directory may prevent a marker from appearing; the remote file remains in the Web UI. Set `{"placeholders": true}` with `PATCH /api/v2/folders/{id}/prefs`, or set `"enable_placeholders": true` on a startup `shared_folders` entry with `"selective_sync": true`.

## Check status, pause, and resume

- If a share stalls, check whether a peer is online, then use **Files** to see whether the file is unselected, waiting for a source, or downloading. Known peer addresses use peer ports, not Web UI ports. If you use Tracker or Relay, see [Hub troubleshooting](rustle-sync-hub.md#connect-daemons-to-the-hub).
- Use the top-level pause button to pause syncing globally. To pause one share, enable **Pause this share** in its sync preferences and save. If a transfer does not restart, check both pause settings and the weekly bandwidth schedule.
- If diagnostics says the shared directory identity cannot be verified, first restore and independently verify the original volume, directory, and `.sync/ID` marker. Once a share has recorded its `.sync/ID` hash and persistent filesystem identity (APFS on macOS; ext-family, XFS, or Btrfs with its subvolume identifier on Linux), a changed device number after reboot or remount alone will not block scans. A share registered by an older version or on another filesystem may not have a persistent volume identifier. If its device number has already changed, explicitly disconnect the share and reconnect it to the verified original directory to establish the identity again. Do not copy `.sync/ID` into another directory or reconnect to an empty replacement mountpoint.
- Disconnecting a share is different from pausing it. Pause if you want to stop temporarily without selecting the local directory again. Restoring an archived file requires write access. A read-only share returns HTTP 403. Check whether the restored version will sync to other peers.

### See a share's peers

Open **Manage → Peers** for a standard or advanced share. The list updates while it is open and keeps the last reported name of peers that go offline. For standard shares, fresh LAN, Tracker, or DHT candidates without a session appear as **Discovered**, not as online. An address may be shown before the device identity is known. A configured address alone is not evidence of discovery. Restarting the daemon clears runtime observations. The roster is not the advanced membership list.

`GET /api/v2/folders/{id}/peers` returns the same share-scoped rows, including `name`, `id`, `online`, `address`, `transport`, and `lastseen`. Discovery-only rows have `discovered: true`, `online: false`, and null name and transport. An address-only row uses an `addr:` ID. Discovery and names do not establish identity or permissions.

## Scanning, bandwidth limits, and resuming from multiple sources

- OS file notifications (inotify on Linux and FSEvents on macOS) can trigger rescans. `folder_rescan_interval` controls periodic scans. Edit `.sync/IgnoreList` at the root of the share to filter files on this node; on macOS, consider ignoring Finder and Spotlight metadata such as `.DS_Store`, `._*`, `.Spotlight-V100`, `.Trashes`, and `.fseventsd` if you do not want to sync them. `.sync/StreamsList` controls syncing of supported Linux and macOS extended attributes (up to 64 KiB per attribute; larger values such as oversized macOS `com.apple.ResourceFork` streams are skipped without blocking sync). Test your rules on a small directory to make sure needed files aren't excluded.
- `download_limit` and `upload_limit` set startup limits in KiB/s, where `0` means unlimited. You can change limits in global settings while the node is running or use a weekly schedule. Schedules use the node's local time. A skipped daylight-saving hour does not run; a repeated hour follows the same rule both times. If the clock cannot be read, global limits apply, without clearing manual pause. In a schedule, `-1` means unlimited and `0` pauses transfers in that direction.
- After a download interruption, a node can reuse verified pieces. If another source has the same signed version, the node can fetch missing pieces from that source. Back up the state directory before moving or clearing it.

## File transfers, archives, and recovery

- Use the Web UI's file sending feature to create a temporary link with an expiration date without setting up a persistent share. The link grants access to the files, so share it only with intended recipients. Before receiving files, check the link, destination, and available disk space.
- A receive link must include a positive file count (`fc`). Ask the sender to generate a new link if an older one omits it. The receiver keeps downloaded staging files if delivery fails; do not remove a failed job before recovering any files you still need.
- When archiving is enabled, files replaced or deleted by a remote peer can be kept in `.sync/Archive` in the share. View versions in the Web UI or through `GET /api/v2/folders/{id}/archive`. Restoring can create a new version that syncs to other peers, so check the destination and permissions first. An ignored file or ignored ancestor prevents restoration (HTTP 409); the archived version is retained. `sync_trash_ttl` controls managed archive retention in days. Previously existing archive files are indexed as legacy versions and are not automatically expired. An archive isn't a separate backup.

## Status and diagnostics

Open **Diagnostics** in the Web UI top bar. Filter history by kind or text, mark notifications as read, inspect and acknowledge alerts, or rescan an affected folder. Acknowledging an alert does not fix it; the alert clears after recovery. Resetting session counters does not disconnect shares or clear history.

CPU usage measures the daemon process. Disk occupancy refers to the filesystem containing daemon state, not individual shares. On Linux and macOS the metrics API also provides process disk read/write rates when available. The Windows port has native diagnostic primitives for CPU time, caller-available disk capacity, and process I/O transfer counters (which include cached file reads/writes and network/device traffic, not physical disk traffic alone). These primitives do not yet enable the native Windows daemon. Structured history retains up to 4,096 events for seven days. Export and cleanup apply to this journal, not system logs. It does not record credentials or request bodies, but may include relative file paths, so review it before sharing.

| Operation | Management API (`/api/v2`) |
| --- | --- |
| Filter history | `GET /client/history` with `kind`, `level`, `folder`, `q`, `since`, `until`, or `limit`. |
| Long-poll for events | `GET /events?after=0&timeout=25`. Use returned `next` for the next request; reload history if `truncated` is true. |
| Notifications | `GET /notifications` lists unread entries; `DELETE /notifications/{id}` marks one read. |
| Alerts | `GET /alerts`, `GET /alerts/{id}`; `PATCH /alerts/{id}` with `{"acknowledged":true}`. |
| Session statistics | `GET /client/session`; `POST /client/session/reset`. Counts all completed tunnels and the outbound subset (`completed_outbound_tunnels`). |
| Metrics and logs | `GET /debug/metrics`, `GET /debug/log.json`; `DELETE /debug/log?before=<Unix seconds>` prunes older entries. |
| Advanced preferences | `GET /client/preferences?q=...` lists supported settings, defaults and allowed choices; `POST /client/preferences/reset` with `{"name":"dlrate"}` resets one setting. |

The legacy `/gui/` session also supports `history`, `events`, `getnotifications`, `deletenotification` and `getlog`. This is a subset of the legacy management actions. The legacy `getstatuses` action returns `value.speed.downspeed` and `value.speed.upspeed` as nonnegative integer content bytes per second, estimated from the four latest 250 ms intervals across peer file transfers. Idle directions return zero after one second without content transfer; metadata, heartbeats and configured rate limits are not counted as transferred content.

The legacy actions `getwebuicontext`, `getappinfo` and `getsysteminfo` require the same authenticated session. `getwebuicontext` returns the top-level `context` string, defaulting to `"{}"`. Configure `webui.context` as JSON text (a string, not a JSON object); the server returns it unchanged on each startup. Do not include secrets in this client-visible context. `getappinfo` reports Rustle Sync branding, standalone application type and placeholder support. `getsysteminfo` returns the platform, hostname, effective OS username and the bundled UI language. Neither information response contains authentication settings or storage/share paths.

Legacy diagnostics also include:

- `getsessionstats`: `value.max_speed`, `value.transferred`, and `value.total_transferred` contain integer `up` and `down` counts (bytes per second for speed, payload bytes otherwise). The cumulative counts start at daemon startup, not a persistent lifetime total. `resetsessionstats` resets session transfer baselines and peaks, preserving cumulative counts, live speed, tunnel statistics and journal history. The modern session endpoint exposes the same counts; its reset also resets tunnel counters.
- `getchartdata`: `type=0` for process CPU percentage, `1` for download and `2` for upload payload bytes/s, with inclusive Unix-second `from` and `to` bounds. Returns measured `{time,value}` points from the last 180 five-second samples. Transfer rates are measured over the sampling interval; missing measurements are omitted.
- `getpeersstat`: the observed peer roster, with peer `id`, local folder `transfer_id`, name, online state, last seen timestamp, address and transport. It does not attribute global payload totals to individual peers.
- `getdisksinfo`: the capacities of accessible filesystems containing daemon storage or mounted shares, deduplicated by filesystem device. `getperformancewarnings` reports filesystems with no available space.
- `getwarnings` and `getlockedfiles`: query a folder using `id` and `isfolder=1`. Warnings expose the actual active folder alerts, including acknowledged alerts until recovery. Locked-file reports contain the last observed busy-file errors (OS EBUSY/ETXTBSY) from applying remote data; successful application clears a report. They are bounded to 1,000 paths, with `limit` from 1 to 1,000 (default 100). They do not enumerate advisory locks or claim to be a complete OS-wide lock scan. Non-folder queries are unsupported.

These are Rustle management responses; exact original-client success payloads and persistence behavior remain unverified.

## Use the management API

See the [API reference](management-api.md) for management routes, authentication, response conventions, a read-only automation example, and the Python Client API.

Creating a folder or generating a new key without choosing a format defaults to D/E/F. Use `version: 2` for A/B or `version: 4` for G/H. Joining with an existing key or link keeps its format. One-time file transfers still default to v4. `POST /api/v2/folders` rejects `"master": true` and supplied M keys with HTTP 400; create or join a linked-device identity with `POST /api/v2/master`.

This example lists local shares with `curl`. Include credentials if you enabled authentication:

```sh
curl -fsS http://127.0.0.1:8888/api/v2/folders
```

Send the configured API key in `X-Api-Key` (not in the URL), or use configured Basic authentication. If Basic is not configured, unauthorized REST requests return a Bearer challenge instead of triggering a browser Basic login prompt. The dashboard's API-key prompt keeps the entered key only in page memory, clears any previously stored session key and requires re-entry after a page reload. A directly authenticated `GET /api/v2/token` can issue a separate, non-renewable 30-minute API token for `Authorization: Bearer …`. A token issued for the legacy `/gui/` interface is cookie-bound and cannot authorize REST requests.

| REST path | Purpose |
| --- | --- |
| `/api/v2/folders` | List or create/join shares. Creating or joining a non-empty local directory requires explicit `"force": true`; otherwise HTTP 400 is returned without registering or indexing the directory. `"master": true` and M identity keys are rejected with HTTP 400; use `/api/v2/master` instead. |
| `/api/v2/folders/{id}/files`, `/api/v2/folders/{id}/prefs`, `/api/v2/folders/{id}/knownhosts` | View files, manage preferences, and manage known peer addresses. |
| `/api/v2/client`, `/api/v2/client/settings` | View node status, pause or resume syncing, and change settings. |
| `/api/v2/jobs`, `/api/v2/master` | Manage temporary file transfers and device identity, respectively. |

In `GET /api/v2/client/settings`, `listeningport` is the TCP port and `udp_port` is the actual µTP UDP port (0 if inactive). If the same UDP port number is unavailable, µTP can bind to a different port. `dht_port` matches `udp_port` when DHT shares its socket.

If a SQLite error reaches the management API, the server returns HTTP 500 with `Storage operation failed`. A failed receive-job registration leaves neither an active job nor a service folder in the database.

See the [management API source](../python/rustle_sync/http_api.py) for details. Responses can contain share keys, so don't paste raw responses into issues.

## Verify sync with two local nodes

After installing Rustle Sync, open two terminals on the same Linux or macOS host. Run the A and B commands in their respective terminals. Use separate paths and ports, and make sure the example ports are free:

```sh
# Terminal A
A_STATE=$(mktemp -d)
rustle-sync serve --storage "$A_STATE" --listen 127.0.0.1:36481 --http 127.0.0.1:8888

# Terminal B
B_STATE=$(mktemp -d)
rustle-sync serve --storage "$B_STATE" --listen 127.0.0.1:36482 --http 127.0.0.1:8889
```

1. Create a fresh empty directory for each node. Don't use directories containing real data. Open `/gui/` on both nodes and create a standard share on A. In B, join using A's read-only key and select B's empty directory.
2. Add A's known address `127.0.0.1:36481` to B's share. Write a test file on A, wait for B to receive it, and compare their contents, for example by running `sha256sum` on both copies. Start with a small file, then try nested directories and a large file that spans multiple pieces.
3. Use a separate test share to check writes in both directions, updates to existing files, and deletions. Only expect both nodes to publish when both have read-write keys.
4. Keep both state directories and reuse `$B_STATE` when restarting B instead of running `mktemp` again. Repeat the sync check. To test resuming a transfer, stop the receiving node partway through a larger download. Restart it and verify that the complete file arrives with matching content. Only record piece reuse as verified if logs or progress confirm it.
5. Stop the processes and clean up the directories you created for the test. Don't reuse test keys.

### Diagnose and report sync issues

| Scenario | What to verify |
| --- | --- |
| Direct connection to a known address | The peers establish a session, and file paths, sizes, and SHA-256 digests match. |
| Share permissions | Record the key type on the sender and receiver. A read-only peer shouldn't publish changes. |
| Metadata and deletions | Check empty files, directories, relative symlinks, updates, and deletions separately. |
| Large files and recovery | Distinguish ordinary downloads, reconnects, process restarts, and actual piece reuse. |
| Discovery and relay | Distinguish known addresses, LAN discovery, Tracker, DHT, and Relay. Verify the route actually used so fallback doesn't hide a failure. |
| Third-party clients | Record the exact version, platform, share type, and direction. Report only what you observed. |

If two live names differ only by case or Unicode canonical form, a destination volume that cannot store both keeps the existing local file, leaves the incoming bytes on the sender, and reports an equivalent-name conflict in the share error. Rename or remove one of the names on a volume that can represent both, then rescan. Case-only renames on a case-insensitive volume publish the new spelling and keep the original contents. Names that the destination can store separately, including on case-sensitive APFS, stay distinct. Reserved metadata names such as `.sync` are never replaced by an equivalent alias such as `.SYNC`. Likewise, if a volume requires valid UTF-8 filenames (such as macOS APFS) and a peer advertises a non-UTF-8 name, the unrepresentable entry is isolated with a share error without touching disk, publishing a false deletion, or blocking unrelated files.

For removable volumes such as exFAT and network shares without hard links, a completed incoming regular file is installed with an atomic exclusive rename if the filesystem provides one. If exclusive rename is unavailable, the daemon uses an atomic hard link when supported. When neither operation is supported, the download cannot be safely installed: the share reports the volume limitation, no partial file is placed at the final name, and an existing local file is not overwritten. Move the share to a volume supporting one of these primitives, such as APFS or a typical Linux filesystem. Permissions, extended attributes, symbolic links and other metadata still depend on the backing filesystem; exFAT is not a substitute for a full Unix filesystem.

Rustle Sync transfers relative symbolic links that stay within the share. A link may refer to a parent directory inside the share, but cannot use `..` after a named path component. This keeps its meaning safe if that component later becomes a link. Unsupported links, such as absolute links, are not installed and do not prevent unrelated entries from syncing. Resilio's share-root ACL marker is not installed as a user file or used to change the receiver's share-root permissions.

For files and directories, Rustle Sync prefers unambiguous POSIX permission bits from the verified version and falls back to the legacy `perm` field. By default, it never changes ownership based on a peer's account information.

When opening an issue, include minimal reproduction steps, expected and actual results, and log excerpts with real keys, private addresses, and personal file names removed. Don't submit third-party binaries, state databases, licenses, or raw packet captures. For automated checks and adapter usage, see [development and tests](development.md).
This checks a same-host Rustle-to-Rustle direct connection, not WAN discovery, relay, or third-party client compatibility.

### Sync POSIX owners and groups

Only if you trust every writer, set top-level `"posix_fs_acl_mode": 1` (numeric IDs) or `2` (local name lookup) in the startup JSON and restart. This affects both sending and receiving. Use `ls -ln` on both ends of a test share to check files, empty files and subdirectories, especially when the same name has different IDs on the two nodes. See [daemon configuration](rustle-sync-daemon.md#posix-ownership-and-permissions).

[Back to the documentation index](../README.md#more-documentation)
