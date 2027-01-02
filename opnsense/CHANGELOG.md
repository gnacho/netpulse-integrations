# Changelog

## [0.1.0-beta.7] - 2027-01-02

- WAN latency and packet loss, read from the default gateway that OPNsense
  monitors. It needs the optional `System: Gateways` privilege; without it
  nothing changes (#121).

## [0.1.0-beta.6] - 2026-12-12

- A credential rejection (HTTP 401 or 403) no longer stops the pusher until a
  restart: it logs the ALERT and pauses with an exponential backoff (5 minutes
  doubling up to 1 hour, reset by a good poll), so an appliance that rejects
  the login while its web service restarts is picked up again by itself (#102).
  The credentials are read once at start: after changing them, restart the
  service.

## Unreleased

- Added the first beta read-only OPNsense pusher, based on official API documentation and synthetic fixtures.
- Reports system identity, interface counters, IPv4 ARP and optional WAN rates from an explicitly selected interface.
- Supports system CA verification, a CA file, a full-certificate SHA-256 pin and an explicit insecure opt-out.
- Added standalone amd64/arm64 packaging and shared-supervisor registration.
- Fixed the Diagnostics API paths, which pointed at a namespace that returns 404 on a real system.
- Counter decoding accepts the unquoted numbers OPNsense 26.7 returns and reads the interface totals from the link row.
- Validated end to end against a fresh OPNsense 26.7 system with a real API key.
- `OPNSENSE_CERT_FP` accepts the colon separated fingerprint printed by the OPNsense GUI.
- The ethernet interfaces are announced as ports, so the dashboard shows their counters. There is no speed and no link description beyond the interface name.
- Reports memory and the hottest temperature sensor, both best effort, so a missing dashboard privilege does not cost the counters.
- Reports uptime and load average from `system_time`, and CPU usage from the first event of the `cpu_usage/stream` SSE feed.
- Reports per-client traffic from `traffic/top` by integrating the sampled rates into per-MAC totals, with the ARP table as the IP to MAC bridge.
- Per-client traffic now prefers Network Insight (`FlowSourceAddrTotals`), which keeps exact per-host byte totals, and falls back to `traffic/top` when the Insight privilege is missing. `out` is traffic towards the host (its download) and `in` is traffic from it, both filtered by the ARP table.
- Validation on user hardware is still required before marking the integration stable.
