# SpaceNetMon autonomous work log

- DOC01 done: REQUIREMENTS.md/README.md/AGENTS.md realigned with implemented Linux enforcement reality, scoped limitations, compile-only Windows/macOS backends, and remaining non-goals; verified with cargo fmt --check + cargo check --workspace
- TLS01 done: Linux TLS application scope strengthened to canonical interpreter executable + optional exact script path (executable | script UI syntax) and optional SHA-256 executable/script pins reusing the firewall prompt identity model; verified fmt, cargo check --workspace, workspace tests, snm-fw windows check, release build, GUI restart PID 19385
- TLS02 done: daemon TLS MITM HTTP/2 blocking rewritten to per-stream semantics — forged 403 END_STREAM only on the blocked stream, HPACK bridging preserves the multiplexed connection; verified fmt, cargo check --workspace, workspace tests, snm-fw windows check, release build, GUI restart PID 64070
