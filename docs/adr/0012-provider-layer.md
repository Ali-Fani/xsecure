# ADR 0012: protocol drivers, sidecar engines and provider sources

- Status: Accepted
- Date: 2026-12-23

## Context

What the app knew about a protocol was spread over `match` statements in the parser, exporter,
config builder and service. A new protocol compiled even when a case was missing, and then silently
counted as, for example, able to carry UDP and safe to connect in a group. WARP, VPN Gate, Aether
and DNSTT are planned, to be built in parallel.

## Decision

Split "provider" into three contracts:

1. **Protocol driver** (`xsecure-core/src/protocols/`): one per `Protocol` variant, picked by an
   exhaustive `match`. Capability facts have no defaults.
2. **Sidecar engine** (`xsecure-service/src/engines/`): describes a helper program; supervision is
   shared and stays in `sidecar.rs`.
3. **Source** (`xsecure-service/src/sources/`): produces servers or identities through a narrow
   context, behind a fixed `providers.*` IPC with typed messages per provider.

The stored format does not change. Provider settings stay out of `settings.set`.

Not abstracted: split routing and DNS, the kill switch, Auto, subscriptions, IKEv2, the shared Xray
process and sing-box itself. There is one of each, or they differ too much.

## Consequences

- A new protocol variant does not compile until it has a driver and answers every fact.
- A new protocol, engine or source is mostly new files plus one registry line, so packages can be
  built in parallel. The steps are in `.claude/skills/add-provider`.
- The server policy (which servers Auto, URL test, ping or an entry may use) is still a handful of
  functions in `ipc_server.rs`, not one place.
- A source's servers are unreadable over IPC, including by the user. If its stored record is
  damaged, ownership fails closed and those servers stay unreadable.
- The work was checked against results recorded from the old code (`protocols/expected.json` and
  the golden files). The plan and the two studies behind it are in `docs/plans/`.
