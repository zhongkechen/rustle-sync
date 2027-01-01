# Security Policy

English | [简体中文](SECURITY.zh-CN.md)

This policy covers the public [zhongkechen/rustle-sync](https://github.com/zhongkechen/rustle-sync) repository: the Rust and Python implementations, the management Web UI and API, the self-hosted Hub, and the published packages and container images for this project.

Read the [threat model](docs/threat-model.md) for what current releases protect, what they do not protect, and which designs in the architecture decision records are still planned.

## Supported versions

Use a current **stable** release. The current stable line is **v0.6.1 or later**.

| Version | Supported |
| --- | --- |
| Latest stable release (`v0.6.1` or later) | Yes |
| Earlier stable releases, including `v0.6.0` | No. Upgrade to the current stable release. |
| Prereleases and alphas (`v0.5.0-alpha.*` and later `*-alpha*` / `*-beta*` / `*-rc*` tags) | No |
| Development builds from `master` or unreleased packages | No |

`v0.6.0` published the Linux `arm64` Rust container image incorrectly: `ghcr.io/zhongkechen/rustle-sync-rust:v0.6.0` on `linux/arm64` contained the Python implementation. Use `v0.6.1` or later. See the [v0.6.0](https://github.com/zhongkechen/rustle-sync/releases/tag/v0.6.0) and [v0.6.1](https://github.com/zhongkechen/rustle-sync/releases/tag/v0.6.1) release notes.

Windows native synchronization is not a supported deployment target yet.

## Report a vulnerability privately

**Do not open a public GitHub issue, pull request, or discussion for a suspected vulnerability.** Public reports can expose users before a fix is available.

Preferred channel: [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) for this repository (Security Advisories). On GitHub, open the repository **Security** tab and use **Report a vulnerability** when that button is available.

This project does not publish a security contact email address. If private reporting is not enabled yet, the repository owner needs to turn it on in the repository security settings. Until then, do not send secrets or exploit details through a public issue.

## What to include

Include enough information for maintainers to reproduce and assess the report:

- Affected component (Rust daemon, Python daemon, Hub, Web UI, management API, CLI, packaging, or container image)
- Affected version or commit, and how it was installed
- Operating system and architecture
- A description of the issue, the expected behavior, and the security impact
- Reproduction steps that use **disposable test data**
- Whether the issue is already public

**Remove secrets and identifying material before you send the report.** Strip or redact:

- Share keys (read-write, read-only, F, M, and advanced-share invitations)
- Passwords, password hashes, API keys, and session tokens
- Complete share links and one-time transfer links
- Peer IDs, device identities, and private host addresses when they are not required to understand the issue
- Real user files, state databases, and raw packet captures

Keep real keys, passwords, tokens, and complete share links out of logs, issues, and commits, as described in [CONTRIBUTING.md](CONTRIBUTING.md).

## Response process

Maintainers will review private reports, confirm whether the issue is in scope, and work on a fix for supported releases. When a fix is ready, they will coordinate disclosure through a GitHub Security Advisory and a patched release when appropriate.

This policy does not set a guaranteed response deadline. Please allow time for investigation, a fix, and a coordinated release.

If a report is out of scope, maintainers may close it or ask you to use a public issue for a non-security bug.

## Scope

### In scope

Reports are in scope when they concern this project's own code or published artifacts, for example:

- Authentication or authorization bypass on the management Web UI or API
- A read-only or F-key peer being able to publish, decrypt, or otherwise exceed its role
- Share keys, passwords, or complete share links being sent to a landing-page server or written to logs by default
- The Hub storing user file contents, or a relay/tracker flaw that exposes file plaintext without the share key
- Container, package, or release-artifact integrity problems in this project's published builds
- Memory-safety or injection issues in the daemon, Hub, or bundled Web UI that an attacker can trigger without already holding the victim's keys or management credentials

### Out of scope

The following are out of scope for this policy:

- **Third-party Resilio Sync itself**, including its proprietary clients, vendor tracker/relay services, and any vulnerability that exists only in that product. Rustle Sync is an independent project and is not affiliated with or endorsed by Resilio Sync's publisher.
- Vulnerabilities in operating systems, container runtimes, reverse proxies, or other software you run beside Rustle Sync
- Issues that require the attacker to already possess a share key, management password, API key, or unrestricted access to the node's state volume or files, when the product documents that possession as the capability
- Denial of service that only consumes resources on a Hub or daemon you chose to expose, without a confidentiality or integrity break, unless the report shows a practical amplification or authentication bypass
- Social engineering, physical access, or malware already running as the same local user or as an administrator
- Reports against unsupported versions, prereleases, or development builds, unless the same issue is present in a supported stable release
- Missing features that are documented as planned and unimplemented (for example local storage encryption, hybrid post-quantum transport, the new encrypted share format, and signed snapshot rollback protection)

A missing defense that the [threat model](docs/threat-model.md) already describes as unprotected is not, by itself, a vulnerability. A case where the implementation fails to enforce a protection the current release claims to provide is in scope.

## Related documents

- [Threat model](docs/threat-model.md)
- [Documentation index](README.md#more-documentation)
- [Installation and deployment](docs/installation.md)
- [Configuration guide](docs/configuration.md)
- [Hub guide](docs/rustle-sync-hub.md)
