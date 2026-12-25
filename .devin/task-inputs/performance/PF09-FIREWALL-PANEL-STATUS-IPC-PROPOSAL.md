# PF09 firewall panel status IPC merge proposal

Status: **not approved, revisit after PF15 results**. Owner decision 2026-12-25: deferred; keep the three separate local IPC calls. Revisit only if the macOS measurements in PF15 show the daemon as a significant part of idle energy. PF09 does not approve a daemon/core IPC interface change by itself, so the implementation in this row intentionally keeps the existing three calls.

## Current measured cost

PF08 measured the GUI firewall status worker performing three separate local IPC requests every 2 s while visible:

- `FirewallStatus`: visible mean 67.0 us, hidden mean 91.9 us
- `TlsInspectionStatus`: visible mean 9.7 us, hidden mean 20.1 us
- `FirewallPrompts`: visible mean 8.8 us, hidden mean 17.7 us

The worker itself accounted for 6.70 CPU ticks/30 s visible and 5.25 hidden in the instrumented Xvfb run, although most of that total was the separate listen-socket scan rather than IPC. The expected merge benefit is therefore modest but real: two fewer local socket round trips, two fewer daemon scheduling/handling operations, and fewer GUI/UI-message wake boundaries per status tick. It is not the largest PF09 benefit; the non-daemon signal/backoff work is independent and must not wait for this proposal.

## Proposed versioned IPC shape

Additive command in `crates/snm-ipc/src/lib.rs`:

```rust
IpcCommand::FirewallPanelStatus
```

Additive result in the same versioned enum:

```rust
IpcResult::FirewallPanelStatus(Box<FirewallPanelStatus>)
```

New Slint-independent domain struct in `crates/snm-core`:

```rust
pub struct FirewallPanelStatus {
    pub firewall: FirewallDaemonStatus,
    pub tls: TlsInspectionStatus,
    pub prompts: Vec<FirewallPrompt>,
}
```

The struct uses owned existing versioned domain types rather than references or a loosely typed map. It is read-only status projection only; it must not include rule mutation, prompt decisions, service installation control, resolver ownership control, or any new authorization-sensitive operation.

## Versioning and compatibility behavior

`IPC_PROTOCOL_VERSION` is currently exact-match checked by both sides. Implementing this proposal would bump the version once (for example 11 to 12) and update app/daemon together in the same release. A mixed-version pair remains unsupported and reports the existing explicit protocol error; there is no silent downgrade because silently dropping firewall/TLS/prompt freshness would be misleading.

The three existing commands remain in the daemon for compatibility inside the release and for focused tests/tools. The app may use `FirewallPanelStatus` only after the version handshake succeeds; because strict version matching already prevents mixed-version operation, no runtime feature negotiation is needed.

## Authorization and security implications

No new authority is requested beyond the union of three existing same-user local IPC read operations. The daemon handler must be implemented as read-only status assembly and must not mutate firewall state, mark prompts as seen, extend apply grace periods, alter resolver ownership, or expose additional process secret material. Existing IPC peer/namespace constraints remain unchanged. Prompt contents retain their current local-user visibility semantics.

## Implementation boundary if approved

1. Add the core struct, IPC command/result, daemon handler, and focused protocol shape tests.
2. Change only the firewall status worker to consume the merged response and then emit the same three existing UI messages in the same order (`Status`, `TlsStatus`, `Prompts`), preserving UI ordering/error presentation as closely as the aggregate result allows.
3. Keep the separate listen-socket scan outside daemon IPC; it is local GUI data, not daemon state.
4. Measure before/after worker scheduler events and phase timings with the existing PF08 harness before accepting the change as a performance win.
