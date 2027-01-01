# Rustle Sync user manual

English | [简体中文](user-manual.zh-CN.md)

Start here to find the guide for installing, configuring, or using Rustle Sync. Use the documentation for the release you deploy.

## Install and deploy

- [Installation and deployment](installation.md): install a published build, start a daemon, and run it as a service or container.
- [Configuration guide](configuration.md): startup file locations, JSONC syntax, precedence, secrets, validation, and examples.
- [Startup configuration reference](configuration-reference.md): per-key types, fresh-state defaults, aliases, and persisted settings.

## Use a running node

- [Use a running node](rustle-sync-usage.md): create and join shares, download selectively, restore files, and verify sync.
- [Advanced sharing](rustle-sync-usage.md#advanced-sharing): invitations, approvals, and per-member permissions.
- [Hub guide](rustle-sync-hub.md): self-host Tracker, Relay, DHT bootstrap, and the share-link landing page.

## Automate

- [CLI command reference](cli-reference.md): shared `serve`, `hub`, and one-shot command flags.
- [Command-line usage](../python/docs/cli.md): one-shot list, pull, resume, publish, delete, offline recovery, and migration.
- [Management HTTP API reference](management-api.md): authenticated REST status, configuration, share and transfer automation.
- [Python API](../python/docs/python-api.md): use Rustle Sync from Python.

## Security

- [Threat model](threat-model.md): assets, trust boundaries, shipped protections, and known limitations.
- [Security policy](../SECURITY.md): supported versions and private vulnerability reports.

## Development

- [Development and tests](development.md): local setup, end-to-end tests, and storage checks.
- [Contributing](../CONTRIBUTING.md): Rust and Python parity, data safety, and verification.
- [Architecture decision records](adr/README.md): storage, transport, sharing, authentication, and discovery design records.

[Back to the documentation index](../README.md#more-documentation)
