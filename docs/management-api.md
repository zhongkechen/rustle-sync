# API reference

English | [简体中文](management-api.zh-CN.md)

Part of the [user manual](user-manual.md). This page covers the two
programmatic ways to automate Rustle Sync: the management HTTP API of a
**running daemon**, and the Python [Client API](#python-api) for one-shot
peer operations. Neither is the peer protocol. Use the documentation for
the version you deploy.

## Choose an automation interface

| Interface | Use it when | Credentials |
| --- | --- | --- |
| [Management HTTP API](#management-http-api) | You need to inspect or change a running node: status, settings, shares, jobs and diagnostics. The same REST interface is used with either the Rust or Python daemon. | Management authentication for that daemon (`webui.login` / password, `webui.api_key`, or a REST token). |
| [Python API](#python-api) | A Python program should list, pull, resume, publish or delete against one known peer and one share key, without driving the local daemon. | A peer address, TCP port and share key. This is not HTTP management authentication. |
| [Shared CLI](../python/docs/cli.md) | The same one-shot list/pull/resume/publish/delete operations should run from a shell, with either executable. | The same peer address and share key as the Python Client. |

The HTTP overview below lists supported methods and common fields. It is
not a promise that every response field or legacy action is interchangeable
with another Sync product. For CLI flags and listing format, see the
[command-line usage](../python/docs/cli.md) and
[CLI command reference](cli-reference.md).

## Management HTTP API

These are Rustle Sync's management routes for a **running daemon**. The
same management interface is used with either daemon.

### Connect and authenticate

The example base address is `http://127.0.0.1:8888/api/v2`. Use the actual
management address and port, not the peer TCP/uTP port. On a remote node,
prefer a loopback listener with an SSH tunnel, or configured HTTPS with a
trusted certificate and authentication. See
[deployment](installation.md#choose-how-peers-connect).

- With no configured credentials, management access is limited to loopback.
  If either management authentication mode is configured, authenticate even
  from loopback.
- With `webui.login` and its password configured, use HTTP Basic
  authentication. The following command prompts for the password rather than
  including it in the command. Replace `admin` with the configured username.

  ```sh
  curl -fsS --user admin http://127.0.0.1:8888/api/v2/client
  ```

- With `webui.api_key` configured, send it in the `X-Api-Key` header.
  The example below prompts without intentionally printing the key or putting
  it in a URL or command-line argument.
- `GET /token` (also `POST /token`) mints a separate 30-minute,
  non-renewable REST token for `Authorization: Bearer <token>`. Use primary
  credentials to request it. Do not use a legacy `/gui/token.html` session
  token for the REST API: that token is cookie-bound.
- Do not permit an HTTPS certificate mismatch, follow an unexpected redirect,
  or send credentials to a peer/Hub/share-link address. Management
  requests with a different Origin are rejected; this is not a cross-origin
  browser API. Keep the API key, password and issued tokens private.

The following complete Python standard-library example reads only local
status, settings and the share count from a configured API-key daemon. It
does not print peer IDs, keys, pathnames or whole response bodies.

```python
import getpass
import http.client
import json
import os

port = int(os.environ.get("RUSTLE_HTTP_PORT", "8888"))
api_key = getpass.getpass("Management API key: ")

def request(method, path, body=None):
    headers = {"Accept": "application/json", "X-Api-Key": api_key}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=35)
    try:
        conn.request(method, "/api/v2" + path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"Management request failed: HTTP {response.status}")
        envelope = json.loads(raw)
        if envelope.get("status") != 200:
            raise RuntimeError("Unexpected management response")
        return envelope["data"]
    finally:
        conn.close()

client = request("GET", "/client")
settings = request("GET", "/client/settings")
folders = request("GET", "/folders")
print("Version:", client["version"])
print("Paused:", client["paused"])
print("TCP peer port:", settings["listeningport"])
print("Active shares:", len(folders["folders"]))
```

Set `RUSTLE_HTTP_PORT` if your loopback management port differs. For HTTPS,
use `http.client.HTTPSConnection` with the configured HTTPS host and port and
a verifying SSL context (for a private CA, use
`ssl.create_default_context(cafile="/path/to/ca.pem")`). Do not disable
certificate verification. Keep a read-only status script separate from
automation that changes settings or files.

### Request and response conventions

All paths in the following tables are **relative to /api/v2**. Use `GET` to
read status; for updates use the listed method, JSON object bodies with
`Content-Type: application/json`, real JSON booleans and numbers, and
URL-encode query values. Keep bodies small (under 64 KiB for portable use).
For an existing resource, obtain its opaque management ID through a list
or create response; do not substitute a share secret, local path, or network
peer ID for an unrelated management ID.

Success is HTTP 200, with JSON such as `{"status":200,"data":{...}}`.
Read `data` for the result, not the outer response as the resource object.
Errors are non-success HTTP responses with a status and error description.
Handle HTTP status before inspecting the result, and verify mutations by
reading the affected resource again. In particular:

| HTTP status | Meaning in common workflows |
| --- | --- |
| 400 | Invalid request or rejected precondition (for example, registering a non-empty folder without explicit force) |
| 401 | Authentication missing or incorrect; do not retry indefinitely |
| 403 | Forbidden operation (e.g. a write to a read-only share or a cross-origin request) |
| 404 | Unknown object or route |
| 409 | Conflict such as restoring an archived version to an excluded destination |
| 410 | Expired receive-job link |
| 500 | Storage operation failed; examine diagnostics without retrying destructive requests |
| 501 | Deleting the local directory through the folder-disconnect API is not implemented |

Unsupported methods can yield 404 or 405 depending on the route/backend.
Do not rely on identical human-readable error text or identical response
bodies following a disconnect. A successful rescan or update does not
assert that a remote peer has received the files.

### Node and settings

| Method and path | Purpose / commonly used fields |
| --- | --- |
| GET `/client` | Version, peer identity, global pause and link configuration |
| PATCH `/client` | `{"paused":true}` or false; global pause is independent of per-share pause |
| GET / PATCH `/client/settings` | Read or change supported persisted runtime settings; see [runtime limits and schedules](configuration-reference.md#runtime-limits-and-weekly-schedule) |
| POST `/client/suggestedfolderpath` | Suggest a free path within the configured directory root from `foldername`; does not create the share |
| POST `/client/shutdown` | Request a clean stop of this daemon; do not use for a health probe |

In settings, `listeningport` is the actual TCP peer port; `udp_port` is
the uTP port (zero if inactive). `dht_port` is the DHT listening port when
active. A firewall rule for the management port does not make a peer
reachable. Use [startup configuration](configuration-reference.md) to
change startup-only settings; not all JSON options can be patched live.

The Rust daemon also exposes `GET/PATCH /client/schedule` on the modern REST
interface. The Python daemon in this version does not implement this route.
For a portable workflow use the Web UI weekly schedule (its legacy
`getscheduler` / `setscheduler` actions work in both implementations).
Do not treat a 404 from Python as evidence that scheduling is unavailable.

### Ordinary and encrypted shares

| Method and path | Purpose / commonly used fields |
| --- | --- |
| GET `/folders` | `folders` and `disconnectedfolders`; local registrations |
| GET `/folders/activity` | Activity list across user shares |
| POST `/folders` | Create/join using absolute daemon-host `path`, optional `name`, `secret` or `link`; for a new share choose `version:2` (A/B), `version:4` (G/H), or omit for D/E/F |
| POST `/secret` | Generate a share key without registering a directory; protect returned keys |
| GET `/folders/{id}`, `/folders/{id}/activity` | Share detail or activity; detail can contain secrets |
| PATCH `/folders/{id}` | Change supported preferences/name; `synclevel:1` for selective, `2` for full, `0` to disconnect |
| GET / PATCH `/folders/{id}/prefs` | Read/update preferences, e.g. `paused`, `searchlan`, `searchdht`, `usetracker`, `relay`, `placeholders` |
| GET / POST / PATCH `/folders/{id}/knownhosts` | List, add `{"host":"192.0.2.10","port":36481}`, or replace using `{"hosts":["192.0.2.10:36481"]}` |
| DELETE `/folders/{id}/knownhosts/{hostId}` | Remove one known address by returned ID; DELETE of the collection removes all |
| GET `/folders/{id}/peers`, `/folders/{id}/peers/{peerId}` | Discovered/online peers, observed transport and identity when known |
| POST `/folders/{id}/link` | Create a share link with optional `readonly` (default true) and `hosts`; needs the configured landing URL |
| POST `/folders/{id}/rescan` | Request a scan; respect pause and mount safety |
| GET `/folders/{id}/files`, `/folders/{id}/files/{fileId}` | List live file entries or retrieve one by ID |
| PATCH `/folders/{id}/files/{fileId}` | Select/evict on selective share with `{"download":true}` or false |
| GET `/folders/{id}/archive` | List versions; optional relative `path` query |
| POST `/folders/{id}/archive/{versionId}/restore` | Restore a version on a writable share; optional `replace` (default false) |
| DELETE `/folders/{id}` | Disconnect locally, keeping files; `fromalldevices=true` removes the share from linked devices |

Use ordinary directory creation in a fresh directory for an initial test.
Non-empty directory registration needs explicit `force:true`, and reconnecting
a replaced mount requires independent verification, not copying `.sync/ID`.
`master:true` and supplied M keys are rejected by `POST /folders`. F-key
replicas do not expose plaintext and cannot use selective sync; see
[share types and offline recovery](rustle-sync-usage.md#choose-what-each-node-keeps).

**Eviction is not deletion.** `download:false` removes only eligible local
copies. Adding `remove:true` to that request explicitly publishes a signed
deletion and requires the writable selective-share preconditions; never add
it just to reduce local storage. Archive restore can synchronize a new
version, including replacing a file if explicitly requested. Read the
[usage and safety guide](rustle-sync-usage.md#file-transfers-archives-and-recovery)
before these operations.

### Advanced shares and linked devices

Advanced shares:
- `GET /advanced` lists local roles; `POST /advanced` creates an owner or
  joins with `path` and an `invite` (optional owner sync `address`).
- `GET /advanced/{id}` gives the role; the owner manages
  `GET/POST /advanced/{id}/invites`, `DELETE /advanced/{id}/invites/{inviteId}`,
  `GET /advanced/{id}/requests`, and `GET/POST /advanced/{id}/members`.
  An invite alone does not grant access. Use the returned request/member ID
  for `approve`, `deny`, `role`, or `revoke`; see the
  [exact advanced request fields](rustle-sync-usage.md#advanced-sharing-management-api).

Linked devices:
- `GET /master` reads the local identity state. `POST /master` creates or
  joins an M identity (optional existing `secret`, `name`,
  `defaultsynclevel` and `known_hosts`). Keep M keys private.
- `PATCH /master` updates identity settings; `DELETE /master` disconnects the
  local identity. `GET /master/devices` lists devices and
  `PATCH /master/devices/{id}` renames a device with `name`.
  Read [linked-device folder removal](rustle-sync-usage.md#remove-a-folder-from-my-devices)
  before removing a share from all devices.

### One-time transfer jobs

| Method and path | Purpose / commonly used fields |
| --- | --- |
| GET `/jobs` | Local jobs and default receive path |
| POST `/jobs/send` | Create send job; optional `name`, `path` or `paths`, `ttl` (seconds), `version` (default 4), `known_hosts`, `commit` |
| POST `/jobs/parse` | Parse a link using `link` without starting a receive job |
| POST `/jobs/receive` | Receive with `link`, optional `path` and known hosts |
| GET / DELETE `/jobs/{id}` | Job status or removal |
| POST `/jobs/{id}/paths`, `/jobs/{id}/commit` | Add paths to a sender draft and finalize it |
| GET / POST `/jobs/{id}/link` | Obtain a committed sender's share link |
| PATCH `/jobs/{id}/ttl` | Update sender's lifetime |
| GET `/jobs/{id}/files` | List job files |
| GET / PATCH `/jobs/{id}/prefs`, `/jobs/{id}/knownhosts` | View/update transfer discovery settings and known addresses |

A receive link requires a positive file count. A parsing response or online
peer alone does not prove the files were received. Inspect the receiver's job
state and verify file contents. Recover needed staging files before deleting
a failed job. Links contain sensitive capabilities; never put them in logs.

### Diagnostics and further references

Use `GET /client/history`, `GET /events?after=0&timeout=25`,
`GET /notifications`, `GET /alerts`, `GET /client/session`,
`GET /debug/metrics`, `GET /debug/log.json`, and
`GET /client/preferences` for read-only inspection. Continue event polling
with the returned cursor `next`; reload history if truncated. Use a client
timeout greater than the chosen long-poll timeout.

The [diagnostics guide](rustle-sync-usage.md#status-and-diagnostics) describes
filters, alert acknowledgment, session reset, journal pruning and preference
reset. These mutations change the daemon's state, so do not invoke them as
health probes. Authentication applies to them as well.

See [shared management tests](../e2e/test_management.py),
[HTTPS tests](../e2e/test_management_tls.py), and the actual implementations
([Python REST](../python/rustle_sync/http_api.py),
[Rust REST](../rust/src/daemon.rs)) for precise details not tabulated here.

## Python API

The Python `Client` talks to one known peer with a share key. It does not
use HTTP management credentials and does not start or configure a local
daemon. Importing `Client` on native Windows currently raises
`NotImplementedError`; synchronization there is not supported yet.

```python
from pathlib import Path

from rustle_sync import Client

client = Client(
    "192.0.2.10",
    36481,
    Path("share-key").read_bytes(),
    peer_id_file="peer.id",
)
for entry in client.list_entries(include_deleted=True):
    print(entry.path, entry.entry_type, entry.state, entry.size)
client.pull("download", delete=False, cache=".pieces")
```

`Client` also provides `list_files()`, `resume()`, `publish()`, and `delete()`.
The same operations are available from the [shared CLI](../python/docs/cli.md).
Keep the key file and persistent peer ID outside shared directories. Do not
paste read-write keys into logs or issues.

### Connect to a peer

```python
Client(
    address, port, key, *,
    peer_id=None, peer_id_file=None, docker_network=None,
)
```

- `address` is an IPv4 or IPv6 address (`str` or `ipaddress` object). An
  IPv4-mapped IPv6 address is stored as IPv4.
- `port` is the peer TCP port, from 1 to 65535. This is not the management
  HTTP port.
- `key` is the share key as `bytes` or ASCII text; surrounding whitespace is
  stripped. Standard shares use A/B or G/H, encrypted shares use D/E/F, and
  device linking uses M. Publishing and deleting require a read/write A, D,
  G or M key. An F key stores ciphertext and cannot decrypt it.
- Specify at most one of `peer_id` (20 raw bytes) and `peer_id_file`. A peer
  ID file may contain 20 raw bytes or 40 hexadecimal characters; if the path
  does not exist, a new ID is created and saved. If neither is given, a new
  ID is generated for that `Client`.
- `docker_network`, when set, must name an internal Docker network. The
  client then reaches the peer through that lab relay. Leave it unset for a
  direct TCP connection.

`from rustle_sync import Client, RemoteFile, RemoteEntry` is the public
import. Each method opens its own connection.

### List files and entries

| Method | Result |
| --- | --- |
| `list_files()` | Live regular files as `RemoteFile` values (`path`, `size`, `pieces`, `available_pieces`), sorted by path |
| `list_entries(*, include_deleted=False)` | Files, directories, symlinks and extended attributes as `RemoteEntry` values, optionally including deletion records |

`RemoteEntry` fields are `path`, `entry_type`, `state`, `size`, `pieces`,
`available_pieces`, and optional `mtime`, `perm` and `link`. Manifest types
are `1` file, `2` directory, `3` symlink and `5` extended attribute; states
are `1` live and `2` deleted. With a D or E key, listing decrypts names and
metadata. With an F key, listing returns the stored ciphertext paths.

### Pull, resume, publish and delete

| Method | Purpose |
| --- | --- |
| `pull(output, *, delete=False, cache=None)` | Download one snapshot into `output` and return the verified file count. Reuse `cache` on later runs. Pass `delete=True` only if remote deletion records should remove local entries. |
| `resume(name, output, cache, *, extra_peers=())` | Resume one root or nested file through the piece `cache`. `extra_peers` is a sequence of `(address, port)` fallbacks. Returns the output `Path`. |
| `publish(source, *, remote_path=None, replace=False)` | Publish a regular file, symlink or directory tree. `remote_path` defaults to the source name. Use `replace=True` only to overwrite existing entries. A selective-sync placeholder cannot be published explicitly and is omitted from directory publication. |
| `delete(remote_path, *, recursive=False)` | Publish a signed deletion for a live remote file or directory. Deleting a nonempty directory requires `recursive=True`. Returns the number of tombstones written. |

A successful `pull` or `publish` against one peer does not by itself prove
that every other peer has the same files. Verify contents on the destination
you care about. For parameters not tabulated here, see the
[client source](../python/rustle_sync/client.py) and
[command-line entry point](../python/rustle_sync/__main__.py).

Before reporting a problem, remove private paths, identities, IP addresses,
passwords, API credentials, tokens and share keys/links from request or response
examples. Do not attach actual state databases. Start from the
[usage guide](rustle-sync-usage.md#verify-sync-with-two-local-nodes) to verify a disposable share first.

[Back to the documentation index](../README.md#more-documentation)
