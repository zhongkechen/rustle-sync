# ADR 0006 — Web UI form login and management API authentication

English | [简体中文](0006-web-ui-form-login.zh-CN.md)

**Proposed · 2026-12-14** · Rust and Python. Neither daemon implements the proposed setting or login endpoints yet.

## Decision

**Default to a login form when the Web UI has a username and password.** Operators can select the browser's HTTP Basic Auth prompt with `webui.auth_mode`. This setting controls how users sign in to the dashboard. Both modes preserve support for HTTP Basic Auth, API keys and existing REST tokens on the management API.

Today, when a password is configured, [Python](../../python/rustle_sync/http_api.py) and [Rust](../../rust/src/daemon/web.rs) issue a Basic challenge before serving the dashboard. The browser controls credential caching, so the page cannot reliably sign the user out. The existing prompt in the [shared frontend](../../resources/assets/app.js) accepts an API key. People managing a node need password manager support, inline errors and an explicit sign-out action. Scripts should keep their existing authentication flow.

## Configuration and upgrades

| Existing configuration | `webui.auth_mode` omitted | Explicit `form` or `basic` |
| --- | --- | --- |
| Complete username and password configuration, with or without an API key | `form` | `form` serves the login page. `basic` retains the browser prompt and protection of static assets. |
| API key only | Keep the existing API key prompt. | Fail startup because login credentials are missing. |
| No credentials | Preserve local loopback access only. | Fail startup because login credentials are missing. |

Both daemons reuse `webui.login` and the existing password or password hash checks. Reject incomplete login credentials, unknown modes and non-string values. Binding to a non-loopback address still requires authentication. Changes take effect on restart.

Upgrading changes the default browser experience for existing password configurations. Reverse proxies or health checks that depend on `GET /gui/` returning `401` with `WWW-Authenticate: Basic` should set `webui.auth_mode` to `basic` at upgrade. Switching back requires no password change. Remove the field before downgrading to a version that does not recognize it.

## Signing in and out

1. **Open the dashboard.** In `form` mode an unauthenticated `GET /gui/` serves only the login page and its required assets. Support browser autofill for username and current password. Wait until login succeeds to load node data or start polling.
2. **Sign in.** Submit the username, password and optional “Remember me” choice to same-origin `POST /gui/session`. Create a fresh session on success and open the dashboard. Return `401` with a generic inline error for invalid credentials. Rate-limit repeated failures and return `429` when the limit is reached.
3. **Reload.** A valid session opens the dashboard directly. `GET /gui/session` returns the session's cross-site request forgery (CSRF) token. Keep it in page memory only. Reloads and new tabs require no password entry.
4. **Sign out or expire.** `DELETE /gui/session` revokes the server session and clears the cookie. Other tabs lose access on their next request. When the session ends, stop polling, clear displayed management data and show the login page. After login, let the user decide whether to retry an unfinished change.

Use a browser session cookie by default and retain the server's 30-minute lifetime. Offer “Remember me” only over HTTPS, unchecked by default. When selected, both the cookie and server session last at most seven days. Both lifetimes start at login. Polling never extends them. Keep a bounded session table in memory. A daemon restart requires a new login.

## Browser and script requests

The presence of `X-Rustle-CSRF` selects form authentication for a REST request, even if the browser also sent Basic credentials. This header alone grants no access. Both daemons must enforce configured credentials on loopback and keep browser sessions separate from REST tokens. Related proposals include [#61](https://github.com/zhongkechen/rustle-sync/pull/61) and [#71](https://github.com/zhongkechen/rustle-sync/pull/71).

| Request | Authentication and failure behavior |
| --- | --- |
| Login page, `/gui/session` and form-mode dashboard requests | Omit `WWW-Authenticate: Basic` on authentication failure to avoid a browser prompt. |
| Dashboard calls to `/api/v2/` in form mode | The shared frontend sends `X-Rustle-CSRF` on every call. Require the form session cookie and a matching token. Return `401` for a missing or expired session and `403` for a token mismatch. Never fall back to cached Basic credentials or a stored API key. |
| Script calls to `/api/v2/` | Keep existing authentication and failure responses. A form cookie alone grants no API access. `/api/v2/token` still requires independent credentials. A form session cannot mint REST tokens. |
| Compatibility endpoints `/gui/token.html` and `/gui/?action=…` | Preserve existing authentication, cookie and token flows. Keep form and legacy sessions separate. |

Use a dedicated, random, opaque, host-only cookie with path `/`, `HttpOnly` and `SameSite=Strict`. Set `Secure` on HTTPS. Check the origin on login and every state-changing form session request. Logout also requires the CSRF token. Use HTTPS for remote management. Set `Cache-Control: no-store` on session responses and dashboard pages. Keep passwords, session identifiers and CSRF tokens out of URLs, logs and browser Web Storage.

### HTTPS behind a reverse proxy

When a trusted reverse proxy terminates HTTPS for the Web UI, the operator must set `webui.public_url` to the browser-facing origin, for example `https://sync.example.com:8443`. This setting does not change the daemon's listener or configure TLS. Accept an absolute HTTP(S) URL with a host and optional port; reject user information, a path other than `/`, a query, or a fragment. Require HTTPS for the TLS-terminating proxy deployment.

Use the configured origin (scheme, host and effective port) for exact origin checks on login and state-changing form requests. Use its scheme to decide whether to set `Secure` and offer “Remember me”, even if the proxy-to-daemon connection uses HTTP. Do not infer the public origin from `Forwarded` or `X-Forwarded-*` headers. Without this setting, use the direct listener's scheme and existing host validation; TLS termination at a proxy does not become trusted implicitly. Restrict direct access to the backend when using a proxy.

## Trade-offs and acceptance

Basic alone is simpler but leaves sign-out behavior to the browser. Requiring every caller to use a form would make existing scripts manage sessions. Supporting both modes adds maintenance work and requires both backends to distinguish browser and script requests. Signing out ends the current form session. Independent API credentials remain valid.

Run the same [end-to-end checks](../../e2e/) against both backends during implementation.

- Exercise first visit, bad password, login, reload, multi-tab logout, expiry and restart in a browser. No Basic prompt should appear in the form flow. Check the standard and remembered lifetimes separately.
- Verify that signed-out users cannot read management data. Reject cross-site submissions and invalid CSRF tokens. Polling after logout cannot sign the user back in or submit changes.
- Run the existing [management tests](../../e2e/test_management.py) in both modes. Retain [asset challenge coverage](../../e2e/test_dashboard.py) for explicit `basic` mode and add cases for default `form`, API key only, unauthenticated loopback and invalid configurations.
- With HTTPS at the proxy and HTTP at the daemon, verify that the configured HTTPS origin passes, a different host or port is rejected, the cookie is `Secure`, and forwarded headers alone cannot enable these HTTPS behaviors.
