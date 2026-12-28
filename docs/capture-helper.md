# Capture helper token handshake

Packet capture is optional and disabled by default. On Linux, macOS, and Windows the unprivileged application can ask the operating-system elevation mechanism to start the same executable as a capture helper. The helper sends framed packets to the application over a loopback TCP connection on a random local port.

## Protocol version 2

The privileged-helper channel is internal protocol version 2. Before spawning the helper, the application:

1. generates 32 random bytes with the already-present `getrandom` dependency;
2. stores them as exactly 64 hexadecimal characters in a `tempfile::NamedTempFile` created with exclusive creation and the crate's user-only tempfile permissions (`0600` on Unix; the platform tempfile security behavior on Windows);
3. closes its own file handle while retaining the temporary-path cleanup object; and
4. passes the token-file path as the third value after `--capture-helper <port> <devices>`.

The helper reads that file, connects to the loopback port, and writes the 32 raw token bytes before any frame. It does not delete the token file.

The application may accept more than one loopback connection during the existing 45-second permission-prompt window. Each accepted connection is first returned to blocking mode because some Unix platforms can inherit the listener's nonblocking mode; if that restoration or the following timeout setup fails, the connection is closed without reading authentication bytes. The accepted connection then receives a two-second read timeout and must present exactly the expected 32 bytes before anything else. The comparison scans all 32 bytes without an early mismatch exit. Wrong, short, empty, timed-out, or old frame-header-first connections are closed and ignored. After a matching handshake the application deletes the token file, clears the temporary read timeout, and processes the existing frame format unchanged.

## macOS activation-time buffer request

macOS capture handles use the explicit `pcap_create`/option/`pcap_activate` sequence solely so the handle can request a 2 MiB libpcap capture buffer with `pcap_set_buffer_size` before activation. Snapshot length, promiscuous mode, and timeout keep the same values previously passed to `pcap_open_live`; Linux, Windows, and other platforms keep that legacy open shape. If any required activation symbol, option, or activation fails, the unactivated handle is closed and the open fails explicitly rather than silently downgrading to an undersized or differently configured capture. Positive `pcap_activate` warnings remain non-fatal, matching libpcap's warning-versus-error return contract.

This is compile-time and unit-testable structure only. The owner explicitly skipped the real-Mac before/after drop measurement for the rescoped MAC11 row, so no drop-rate improvement or runtime benefit is claimed. The manual oracle for a future real-Mac validation run is M-12 in `docs/platform-validation.md`.

## Security boundary

This handshake prevents local processes that cannot read the user-only token file from winning the loopback connection race and injecting packet frames. It also prevents accidental capture of an unrelated process connecting to the random port.

It is not a security boundary against a process already running as the same desktop user, because such a process can generally read that user's temporary files. It is not a replacement for operating-system user isolation, and it does not make packet capture evidence complete or exact for every platform/network configuration.

## Evidence status

The protocol parsing, token-file shape, quoting, rejection, timeout, blocking-restoration ordering/failure, and old-protocol tests are platform-independent Rust unit tests executed on Linux, with Linux-scoped direct socket-mode regression tests. External MAC02 verification on 2026-12-27 passed Linux workspace compilation and tests, the Linux release build, the read-only static gate, and 37 focused capture tests. It did not perform elevated capture runtime validation or fresh macOS/Windows compilation locally. The every-push GitHub Actions macOS job remains the post-push macOS compile/test gate, but no post-MAC02 run can exist before the finalize commit is pushed. Windows command construction is fixture-tested on Linux; no fresh Windows compile or runtime result is claimed here.

For MAC11, the isolated `.devin/mac11-capture-probe` crate typechecked the real `capture.rs` module on Linux, typechecked its Linux test target, and typechecked it for `x86_64-apple-darwin` without compiling `snm-app` or `snm-app-ui`; the activation ordering/buffer-size logic itself is covered by Linux-runnable injected-input unit tests. That is compile evidence only: no macOS binary was executed, no elevated capture runtime validation occurred, no real-Mac drop counter was measured, and the owner-skipped before/after comparison remains absent. This document is not runtime validation of real elevated capture on Linux, macOS, or Windows; successful real-system capture behavior still requires manual platform validation.
