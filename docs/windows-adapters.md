# Windows network inventory foundation

The Windows-specific Rust and Python modules take a read-only IP Helper
snapshot, without subprocesses, DNS requests, router probes or modifying
routes:

- `GetAdaptersAddresses`: operationally up adapters and preferred unicast
  addresses, exact Unicode friendly name and adapter ID, IPv4/IPv6 interface
  index, prefix and IPv6 scope. IPv4 directed broadcast is derived from
  prefixes 1–30; /31 and /32 do not have directed broadcasts.
- `GetIpForwardTable`: IPv4 indirect default routes. Select the lowest
  combined route metric on an active IPv4 adapter, then index and gateway
  address for deterministic ties. An explicitly configured NAT-PMP
  gateway still takes precedence over discovery. Missing inventory or
  routes do not cause a mapping or a guessed gateway.
- Exact friendly-name or adapter-ID matching, optionally scoped IPv6
  literals, refuses ambiguity across adapters; multiple addresses on one
  adapter are ordered numerically. A missing match does not use a different
  adapter.

Native tests exercise the same production modules on Windows x64 using
loopback addresses and the available adapter and routing inventory. They
do not change adapters, routes, or mappings. Portable fixtures cover
selection, prefixes, scope, ambiguous matches and gateway precedence.
The LAN selectors and default-gateway readers use the new inventory on
Windows, but the full daemon still requires additional Windows ports.

This is a foundation for #116/#559, not evidence of full Windows
networking support. Real multi-adapter hardware, multicast/broadcast
discovery between hosts, interface changes, and actual NAT-PMP/UPnP
gateway mapping require separate end-to-end acceptance.
