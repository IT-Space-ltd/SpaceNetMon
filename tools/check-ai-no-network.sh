#!/usr/bin/env bash
# Dependency/source boundary for spacenetmon-ai. The helper is not a network
# client; even on platforms without hard socket sandboxing this check is the
# enforced safeguard required by the owner guidance. The package lists are
# explicit allowlists rather than a best-effort network-crate denylist: every
# newly introduced dependency, even an innocent utility crate, fails here until
# the developer reviews whether it belongs inside the no-network helper.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail() {
    echo "spacenetmon-ai no-network audit FAIL: $*" >&2
    exit 1
}

command -v cargo >/dev/null 2>&1 || fail 'cargo is not available'

audit_tree() {
    local package=$1
    local allowed_file=$2
    local actual_file
    actual_file=$(mktemp)
    if ! cargo tree -p "$package" --locked --target all --prefix none --format '{p}' \
        | awk '{print $1}' \
        | sort -u >"$actual_file"; then
        rm -f "$actual_file"
        fail "cargo tree failed for $package"
    fi

    local unexpected
    unexpected=$(comm -13 <(sort -u "$allowed_file") "$actual_file")
    rm -f "$actual_file"
    if [ -n "$unexpected" ]; then
        printf '%s\n' "$unexpected" >&2
        fail "unreviewed crate(s) entered the $package dependency tree; audit network capability before allowlisting"
    fi
}

protocol_allowed=$(mktemp)
helper_allowed=$(mktemp)
trap 'rm -f "$protocol_allowed" "$helper_allowed"' EXIT

# AI12 review: sha2 and its pure Rust support crates are allowlisted because
# exact local model-package hashes must be verified before helper startup. They
# provide digest/hex-type or CPU-feature detection support only and contain no
# network client or socket API.
cat >"$protocol_allowed" <<'ALLOWED'
block-buffer
cfg-if
const-oid
cpufeatures
crypto-common
digest
hybrid-array
itoa
libc
memchr
proc-macro2
quote
serde
serde_core
serde_derive
serde_json
sha2
snm-ai
syn
typenum
unicode-ident
zmij
ALLOWED

cat >"$helper_allowed" <<'ALLOWED'
ahash
aho-corasick
allocator-api2
autocfg
base64
bit-set
bit-vec
bitflags
block-buffer
bumpalo
bytemuck
bytemuck_derive
byteorder
candle-core
candle-nn
candle-transformers
castaway
cfg-if
cfg_aliases
compact_str
const-oid
constant_time_eq
cpufeatures
crc32fast
crossbeam-deque
crossbeam-epoch
crossbeam-utils
crunchy
crypto-common
daachorse
darling
darling_core
darling_macro
dary_heap
derive_builder
derive_builder_core
derive_builder_macro
digest
dyn-stack
dyn-stack-macros
either
enum-as-inner
equivalent
errno
esaxx-rs
fancy-regex
fastrand
float8
fnv
foldhash
gemm
gemm-c32
gemm-c64
gemm-common
gemm-f16
gemm-f32
gemm-f64
getrandom
half
hashbrown
heck
hermit-abi
hybrid-array
ident_case
indexmap
itertools
itoa
js-sys
libc
libm
linux-raw-sys
lock_api
log
macro_rules_attribute
macro_rules_attribute-proc_macro
memchr
memmap2
minimal-lexical
monostate
monostate-impl
nix
nom
num-complex
num-traits
num_cpus
once_cell
parking_lot
parking_lot_core
paste
pastey
pin-project-lite
ppv-lite86
proc-macro2
pulp
pulp-wasm-simd-flag
quote
r-efi
rand
rand_chacha
rand_core
rand_distr
raw-cpuid
rayon
rayon-cond
rayon-core
reborrow
redox_syscall
regex
regex-automata
regex-syntax
rustix
rustversion
ryu
safetensors
same-file
scopeguard
seq-macro
serde
serde_core
serde_derive
serde_json
serde_plain
sha2
smallvec
snm-ai
snm-ai-helper
spm_precompiled
stable_deref_trait
static_assertions
strsim
syn
synstructure
sysctl
tempfile
thiserror
thiserror-impl
tokenizers
tracing
tracing-attributes
tracing-core
typed-path
typenum
unicode-ident
unicode-normalization-alignments
unicode-segmentation
unicode_categories
version_check
walkdir
wasip2
wasm-bindgen
wasm-bindgen-macro
wasm-bindgen-macro-support
wasm-bindgen-shared
winapi-util
windows-link
windows-sys
wit-bindgen
yoke
yoke-derive
zerocopy
zerocopy-derive
zerofrom
zerofrom-derive
zeroize
zeroize_derive
zip
zmij
ALLOWED

audit_tree snm-ai "$protocol_allowed"
audit_tree snm-ai-helper "$helper_allowed"

scan_paths=(
    crates/snm-ai/src
    crates/snm-ai/tests
    crates/snm-ai/build.rs
    crates/snm-ai-helper/src
    crates/snm-ai-helper/tests
    crates/snm-ai-helper/build.rs
)
network_regex='(std::net::|TcpStream|TcpListener|UdpSocket|reqwest::|ureq::|hyper::|socket2::|tokio::net|hickory_|trust_dns|libc::(syscall|socket|socketpair|bind|connect|listen|accept|accept4|sendto|sendmsg|sendmmsg|recvfrom|recvmsg|recvmmsg)|Win32_Networking|WSASocket|ws2_32)'
if grep -RniE "$network_regex" "${scan_paths[@]}" >/dev/null 2>&1; then
    grep -RniE "$network_regex" "${scan_paths[@]}" >&2 || true
    fail 'network API use was found in snm-ai/snm-ai-helper source or tests'
fi

for manifest in crates/snm-ai/Cargo.toml crates/snm-ai-helper/Cargo.toml; do
    if sed -n '/windows-sys/,/\]/p' "$manifest" | grep -q 'Win32_Network'; then
        fail "$manifest enables a windows-sys networking feature"
    fi
done

printf '%s\n' 'spacenetmon-ai no-network dependency/source audit: PASS'
