# Contributing to Rustle Sync

English | [简体中文](CONTRIBUTING.zh-CN.md)

This guide applies to all contributors, including AI assistants. See the [development guide](docs/development.md) for setup and test commands and [end-to-end tests](docs/development.md#end-to-end-tests) for cross-implementation coverage.

## Keep Rust and Python behavior identical

`rust/` and `python/` implement the same product. When adding, changing, fixing or removing a feature, check both implementations and update all affected code, tests and documentation in the same change. Document the impact of existing differences and fix those in scope. Never reduce functionality in one implementation to make the other easier to maintain.

| Area | Required parity |
| --- | --- |
| Storage | Match the `--storage` directory layout, filenames, formats, field types, defaults, versions, migrations and shared-folder `.sync/` metadata. After one implementation stops, the other must be able to read and write the same state and switch back without manual conversion or reinitialization. |
| Network protocol | Match versions, handshakes, message encoding, encryption, signatures, discovery, relay, transfers, retries and error handling. Both implementations must accept or reject the same messages under the same conditions in either peer role. |
| HTTP API | Match routes, methods, authentication, authorization, parameters, response fields and types, status codes, error formats and side effects. Clients must be able to switch backends without changing request or response handling. |
| CLI | Match `rustle-sync` subcommands, positional arguments, options, aliases, defaults, precedence, validation, help text, stdout, stderr and exit codes. The same scripts must work with both executables. |
| Web UI | Maintain one set of frontend resources in the shared [`resources/assets/`](resources/assets/) directory. Match pages, layout, copy, controls, workflows, permissions and error messages. Never hide features based on the backend language. |
| Configuration | Match JSON fields, types, defaults, validation, precedence relative to CLI options, when settings take effect, live reload support and behavior after restart. |

> **Use separate volumes until round-trip compatibility is verified for the versions you deploy.** Follow the [README](README.md) for your release. Use only disposable test data to exercise switching.

## Protect files and access rights

- Protect existing files against interrupted downloads, failed verification, full disks and process crashes. Replace a file only after verifying the complete new version. Recheck the destination before replacement to avoid overwriting concurrent local edits.
- Distinguish user deletions, unlinking a share, evicting a local copy, ignoring files and temporary loss of directory access. Unlinking must preserve local files. Selective eviction must never propagate a deletion. Never infer deletions from a failed scan or a missing mount.
- Enforce permissions at every entry point. Read-only peers cannot publish changes or deletions. F-key replicas can only store and forward ciphertext. Enforce advanced share approvals, role changes and revocation across reconnects and restarts.
- Keep real keys, passwords, tokens and complete share links out of logs, errors, test reports, issues and commits. Keep share keys in URL fragments so the landing page server never receives them.

## Preserve compatibility with earlier releases and third-party clients

Rustle Sync guarantees backward compatibility only for features that shipped as non-experimental in an official stable release. Development builds and prereleases (alpha, beta and release candidates) establish no compatibility guarantees. Experimental features are excluded even in stable releases. Rust and Python must still behave identically within the same version, including for experimental features.

- For features covered by this guarantee, preserve compatibility across storage, the wire protocol, configuration, the HTTP API and the CLI. For breaking changes affecting those features, document the impact, upgrade order and migration procedure. Verify the migrated data.
- Preserve interoperability with supported Resilio Sync versions and share types. Record the exact client version, platform, share type, direction and result tested. Distinguish observations from assumptions. Negotiate capabilities for protocol extensions and preserve behavior that supported peers can use.
- Provide shared test vectors for protocol changes, including valid and invalid inputs. Keep proprietary third-party source code, binaries, license files, real user state databases and raw packet captures out of the repository.

## Handle large files and bound resource use

- Transfer files in pieces and verify data as it streams. Support resuming interrupted downloads, fetching from multiple peers and reusing verified blocks. Avoid loading large files into memory, redundant hashing, unnecessary directory scans and whole-file copies.
- Prefer a temporary file in the destination directory. Write verified pieces at their offsets and track progress with a bitmap. Check which data can be reused after a restart, then atomically replace the destination on the same filesystem when complete. Reuse unchanged blocks for partial updates where possible. Preserve necessary integrity and conflict checks.
- Bound concurrent connections, caches, queues and retries. Network operations need timeouts, cancellation and recovery. Measure disk I/O, peak space and memory when evaluating performance. Preserve data integrity and protocol compatibility.

## Verify changes

For bug fixes, add a regression test that reproduces the failure before the fix. Prefer shared [`e2e/`](e2e/) tests with identical inputs and expectations for normal, boundary and failure cases. Use isolated temporary directories, test keys and separate ports.

For core synchronization changes, run the affected cases with `python3 e2e/run.py` using the following `--target-adapter` and `--peer-adapter` pairs. Use `--profile all --list` to discover cases and `--case` to select them. Supply absolute executable paths.

| Target | Peer | Coverage |
| --- | --- | --- |
| Python | Python | Python peers |
| Rust | Rust | Rust peers |
| Python | Rust | Python as the implementation under test |
| Rust | Python | Rust as the implementation under test |
| New version | Earlier official stable release | Verify features that were non-experimental in that release and record both versions |

Add the checks relevant to the change.

- **Storage** — Add persisted-state assertions to the feature's E2E case. Verify each target against [the v1 contract](docs/adr/0001-local-storage-format.md), independently of the peer implementation. Use pair selection for wire behavior and restart the same target for persistence. A stopped-volume handoff is a deployment check, not a separate suite per feature.
- **Resume** — Interrupt and resume a multi-piece transfer. Verify the result and show that previously verified pieces were reused. A successful download alone cannot rule out a full re-download.
- **Networking** — When testing LAN discovery, Tracker, DHT, Relay or uTP, isolate other paths or record the mechanism actually used so fallback cannot mask failure.
- **Web UI** — Exercise the affected browser workflows against both backends. Verify visible results and underlying state changes.

Never use stubs, simulated success or hardcoded results to pass tests. Do not hide failures by deleting or skipping tests, weakening assertions, lowering expectations for one implementation or increasing timeouts without evidence.

## Design GitHub Actions workflows

- Filter by changed paths wherever possible. Use `paths` or `paths-ignore` to skip unrelated workflows. For required PR checks, keep the workflow triggered, filter individual jobs and verify their results in the gate. Include shared resources, build scripts and the workflow itself.
- Minimize `workflow_call`. Declare jobs and dependencies directly so the GitHub Actions graph shows execution order and where a failure occurred.
- Prefer composite actions or scripts to reuse execution logic. Duplicate workflow orchestration settings, such as triggers, job dependencies or test matrices, only when needed for precise path filtering or a clearer job graph.

## GitHub issue and PR labels

Label an issue by the work it requests and a pull request (PR) by what its diff actually delivers. Use one primary label when one applies.

| Label | Issue | Pull request |
| --- | --- | --- |
| `bug` | Existing behavior is incorrect or has regressed. Include the expected behavior and what happened instead. | Corrects existing behavior, including a broken build, CI workflow, or test runner. A regression test that accompanies the fix does not change the label. |
| `enhancement` | Requests a new capability or an extension to existing behavior. | Adds a capability, such as support for a new platform. Incidental fixes or documentation do not change the primary label. |
| `documentation` | Requests a documentation correction, clarification, or design proposal. | Primarily changes documentation or proposes an ADR without implementing it. A PR that implements an ADR is classified by what the code does. |

Classify a PR independently of the issue it links to. For example, a docs-only PR that clarifies a workaround for a bug is `documentation`, not `bug`. A dependency-only update, packaging cleanup, or test-coverage change need not receive any of these three labels.

Add auxiliary scope labels alongside the primary label when applicable; they provide context and do not replace the primary label.

| Category | Labels | Issue | Pull request |
| --- | --- | --- | --- |
| Platform | `linux`, `macos`, `windows` | Apply when a bug, feature, or behavior is specific to one or more operating systems (for example, OS-specific file watching, packaging, or CI). Omit for platform-agnostic work. | Apply when the diff targets one or more specific operating systems. Omit for cross-platform changes. |
| Implementation | `rust`, `python` | Apply `rust` or `python` when the issue is specific to that implementation, or both when it explicitly tracks work across both codebases. Omit for implementation-agnostic items such as shared protocol design, Web UI assets, E2E harness, or general docs. | Apply `rust` or `python` when the diff changes that implementation's directory (`rust/` or `python/`), dependencies, packaging, or CI, or both when it updates both implementations. Omit when neither implementation is changed. |

Combine primary and auxiliary labels as needed—for example, `bug` + `windows` + `rust` for a Windows-specific bug in the Rust daemon, `enhancement` + `macos` + `rust` + `python` for macOS support across both implementations, or `documentation` + `linux` for a docs-only PR about Linux behavior. When the repository begins tracking work for another operating system, add a matching lowercase platform label. Keep other applicable auxiliary labels such as `dependencies` and `accessibility`.

## Submit and release

- Keep each PR focused on one problem and avoid unrelated refactoring. Prefer existing dependencies and explain why any new ones are needed. Update affected English and Simplified Chinese documentation together.
- Review the diff and run relevant format checks and tests before committing. Report results, omitted checks and reasons, known differences and possible regressions. Claim support only for implemented and verified behavior.
- Keep Rust and Python package versions, container images and release tags aligned for the same release, using each ecosystem's version syntax. Publishing releases and deploying to production require explicit authorization.
