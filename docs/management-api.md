# Management HTTP API reference

English | [简体中文](management-api.zh-CN.md)

Part of the [documentation index](../README.md#more-documentation). These are Rustle Sync's management
routes for a **running daemon**, not the peer protocol or the Python
[one-shot Client API](../python/docs/python-api.md). The same management
interface is used with either daemon. Use the documentation for the version
you deploy; this is an overview of supported methods and common fields, not
a promise that every response field or legacy action is interchangeable with
another Sync product.

## Connect and authenticate

The example base address is `http://127.0.0.1:8888/api/v2`. Use the actual
management address and port, not the peer TCP/uTP port. On a remote node,
prefer a loopback listener with an SSH tunnel, or configured HTTPS with a
trusted certificate and authentication. See
[deployment](installation.md#choose-how-peers-connect).

- With no configured credentials, management access is limited to loopback.
  Official container images also allow that passwordless mode for
  Docker-forwarded requests whose `Host` header is loopback. If either
  management authentication mode is configured, authenticate even from
  loopback.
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

## Request and response conventions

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

## Node and settings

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

## Ordinary and encrypted shares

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

## Advanced shares and linked devices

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

## One-time transfer jobs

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

## Diagnostics and further references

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
The [one-shot Python Client API](../python/docs/python-api.md) takes a
peer address and share key, not HTTP management credentials.

Before reporting a problem, remove private paths, identities, IP addresses,
passwords, API credentials, tokens and share keys/links from request or response
examples. Do not attach actual state databases. Start from the
[usage guide](rustle-sync-usage.md#verify-sync-with-two-local-nodes) to verify a disposable share first.

[Back to the documentation index](../README.md#more-documentation)
