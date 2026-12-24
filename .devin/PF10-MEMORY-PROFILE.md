# PF10 heap/memory profile and embedded-data optimization

## Profiling scope, commands, and artifacts

PF10 profiled before implementation. Three evidence classes were used because no single low-risk profiler attributes file-backed Rust rodata, SQLite page cache, Mesa internals, and ordinary malloc heap in the same format:

1. **Valgrind Massif heap profile** of the Linux GUI in isolated Xvfb with `SPACENETMON_DATA_DIR=/tmp/snm-massif-out/data`:
   ```sh
   env -u WAYLAND_DISPLAY SPACENETMON_DATA_DIR=/tmp/snm-massif-out/data \
     valgrind --tool=massif --time-unit=ms \
       --massif-out-file=/tmp/snm-massif-out/massif.out \
       /tmp/snm-massif-out/spacenetmon
   ```
   The process was terminated after 88.25 simulated seconds. Artifact summary: `/tmp/snm-massif-out/massif.out` is 2,007,238 bytes; `ms_print` reports 99 snapshots and peak detailed snapshot 81 at 75.448 s. This profiles malloc heap, not resident file-backed executable/rodata pages.
2. **Controlled whole-process renderer/blacklist variants** using the release GUI in isolated Xvfb, isolated pre-seeded data, `/proc/<pid>/status` sampled once per second for 20 seconds, and final `smaps`/`smaps_rollup` captures. The software-renderer variant was launched with `SLINT_BACKEND=winit-software`; the default variant omitted `SLINT_BACKEND`. Artifact summary: `/tmp/snm-memory-variants/results.csv` plus per-variant `smaps-20` and `smaps-rollup-20` files.
3. **GeoIP A/B probe** using the same software-renderer harness and the ordinary app-downloaded DB-IP Lite files. Artifact summary: `/tmp/snm-memory-geo/results.csv`, final smaps copies, country database 8,412,283 bytes SHA-256 `83d74f5ddede7aa8a842e4025318f5428e06db969593a9210b92c80b17c09c1d`, ASN database 9,732,632 bytes SHA-256 `c9d3c3f57a9dc394e754094f5ff8d596857066efd4a5a862afe817bc97b98f66`.

The runtime measurements are Linux/Xvfb evidence only. They are not Windows/macOS/FreeBSD runtime evidence and do not represent a hardware-accelerated compositor.

## Idle-memory attribution

### Dominant cost: unaccelerated OpenGL renderer state

Massif peak snapshot 81 reported:

- total heap: 334,348,720 bytes (318.86 MiB), split into 328,873,781 useful bytes and 5,474,939 allocator-extra bytes;
- 239,099,408 bytes (71.51 percent of the peak) under `libgallium-25.2.8`/Mesa allocation frames, with FemtoVG shader-program compilation call sites visible in the application-side portion of the stack.

The controlled 20-second populated idle measurements confirm that this is not a Massif artifact:

| variant | final RSS KiB | final anonymous KiB | final file-backed KiB | peak HWM KiB |
|---|---:|---:|---:|---:|
| default renderer, blacklist enabled | 314,812 | 201,592 | 106,360 | 330,704 |
| software renderer, blacklist enabled | 95,484 | 49,244 | 39,424 | 128,548 |
| default renderer, blacklist disabled | 301,132 | 186,292 | 107,980 | 301,132 |
| software renderer, blacklist disabled | 80,612 | 34,368 | 39,428 | 85,688 |
| software renderer, empty database | 83,552 | 37,492 | 39,244 | 83,944 |

Thus the unaccelerated FemtoVG/Mesa path costs roughly 219,328 KiB RSS and 152,348 KiB anonymous memory relative to the already-compiled Slint software renderer in the same blacklist-enabled fixture. This is the largest measured cost by an order of magnitude.

Final-software smaps attribution is necessarily coarser than Massif. In the blacklist-enabled software measurement, application binary/rodata mappings were about 26,272 KiB RSS, allocator heap mappings about 17,248 KiB, anonymous non-heap mappings about 29,836 KiB, font/text mappings about 5,844 KiB, and application data-file mappings only about 32 KiB. The binary/rodata figure is primarily file-backed resident data and must not be confused with heap copying.

### Embedded/offline data

- **Catalog:** `catalog.sqlite` is 14,172,160 bytes but is not embedded in the executable and is not decoded wholesale into rows. It is opened read-only as SQLite; schema/checksum validation and queries populate bounded SQLite page-cache allocations. Massif showed about 2.5 MiB of SQLite page-cache allocation during early catalog scanning, while steady-state smaps showed only tens of KiB of catalog/user database file mappings. The catalog is therefore not the major idle-memory cost. SQLite cache sizing remains PF13 scope.
- **Icon pack:** `icons.pack` is 2,431,055 bytes embedded as readonly binary data. It is parsed once as a zero-copy pack and individual SVG icons are decoded only on demand. Massif showed individual premultiplied RGBA image allocations around 1.0–1.7 MiB during UI image use, but no multi-megabyte persistent decoded pack. Lazy wholesale restructuring is therefore not justified by evidence.
- **OUI registry:** `oui.pack` is 635,782 embedded readonly bytes. It is parsed once into one compact packed table and queried by binary search; this is already small, lazy, and offline.
- **Adblock/threat seeds:** the embedded gzip inputs are 652,759 bytes (StevenBlack) and 3,679,897 bytes (Phishing Database active domains). The controlled software-renderer measurements show 49,244 KiB anonymous with blacklist enabled versus 34,368 KiB with it disabled, a 14,876 KiB final delta. This is real application-owned memory and includes decoded matcher/FST state, but replacing that engine or changing feed representation is a larger semantic risk than this row's measured low-risk slice. It remains a documented future optimization candidate, not a justification to remove offline protection data.
- **GeoIP:** before optimization both DB-IP Lite MMDB files were copied fully into anonymous memory with `maxminddb::Reader<Vec<u8>>`. Together the measured files are 18,144,915 bytes (17.30 MiB). The software-renderer GeoIP probe ended at 115,060 KiB RSS/68,592 KiB anonymous versus 95,484/49,244 KiB for the comparable no-GeoIP measurement: a 19,576 KiB RSS and 19,348 KiB anonymous delta. This is the clearest proven embedded-data copy.
- **World map:** the retired raster world-map data is not a live major cost. The remaining centroid table embedded through `include_str!` is only about 5.3 KiB on disk and parsed into a small lazy lookup when used.
- **Fonts/platform libraries:** font/text mappings were about 5.8 MiB RSS in both renderer variants and are mostly file-backed/shared library or cache pages. They are not embedded application data and are not a safe PF10 rewrite target.
- **Connection/device/scorecard/Assistant models:** the populated fixture did not produce a cost approaching the renderer or GeoIP copy. Their bounded runtime rows remain unexplained small/residual memory rather than a proven large duplicate cache.
- **SQLite cache/pages:** visible as a few MiB of transient heap during catalog validation/queries, not as a 14 MiB decoded catalog. PF13 separately measures cache-size tradeoffs.

## Post-profile idle RSS target

The target established from the profile before optimization is scoped to the measured Linux/Xvfb **already-unaccelerated** populated idle case with GeoIP present:

- final 20-second idle RSS at or below **110 MiB** (112,640 KiB); and
- final anonymous RSS at or below **60 MiB** (61,440 KiB);

while preserving offline behavior, the explicit `SLINT_BACKEND` override, and the default renderer selection on platforms/displays without evidence that they are unaccelerated. This target is intentionally not a hardware-accelerated-desktop claim: accelerated OpenGL does not have the measured llvmpipe allocation pattern, so forcing software everywhere would be a behavior regression rather than an evidence-based optimization.

## Implemented measured low-risk changes

1. **GeoIP MMDBs are memory-mapped on Linux.** `GeoResolver` now prefers `maxminddb::Reader::open_mmap` on Linux and keeps a heap-reader fallback if mapping fails; non-Linux platforms retain the heap reader. Lookup behavior and database availability semantics are unchanged. Downloaded/imported MMDB replacement now writes a temporary sibling, syncs it, and replaces the completed directory entry rather than truncating the file in place; a focused replacement test uses a hard link to pin proof that the previous file object is not modified. This is required for the mmap ownership/lifetime safety boundary. The remaining explicit boundary is that the unsafe maxminddb API requires the backing bytes not to change while the reader exists. SpaceNetMon's own writers satisfy that requirement through pathname replacement, but deliberate external in-place editing of the user-writable data file remains outside what the application can enforce; replacing or removing the pathname itself does not mutate the existing mapped file object.
2. **Linux uses the already-compiled Slint software renderer only when there is positive evidence that the display is already unaccelerated.** The narrow evidence is an explicit software-GL environment (`LIBGL_ALWAYS_SOFTWARE` or a llvmpipe/softpipe/swrast Mesa override), Wayland without a DRM device, or X11 without DRI2/DRI3 direct-rendering support. An explicit non-empty `SLINT_BACKEND` always wins. There is no Xvfb-name/test special case, no renderer change on Windows/macOS/FreeBSD, and no removal of the FemtoVG renderer or platform fallback support.
3. **No larger embedded-data rewrite was implemented.** The measurements do not prove a wholesale catalog, icon-pack, or OUI decoded copy. Rewriting adblock/threat matcher storage could save memory but is not the smallest safe slice and risks offline matching semantics; it is deferred rather than hidden.

<!-- PF10_EXTERNAL_MEASUREMENT_BEGIN -->
## External after-implementation measurement

Generated by `.devin/analyze-pf10-memory.py` at 2026-12-24T19:04:53+00:00 from `.devin/verification/pf10-memory/`. The external command shape was:

```sh
./.devin/measure-pf10-memory.sh target/release/spacenetmon \
  .devin/verification/pf10-memory .devin/verification/pf10-geo-input
```

Both variants used the same isolated pre-seeded 1000-row fixture and the same local DB-IP Lite inputs. `forced-femtovg-geo` set `SLINT_BACKEND=winit-femtovg`; `automatic-xvfb-geo` unset renderer overrides and exercised the new unaccelerated-display policy. Measurements are sequential 20-second idle samples, not interactive tab-switch measurements.

| variant | final RSS KiB | final anonymous KiB | final file-backed KiB | peak HWM KiB |
|---|---:|---:|---:|---:|
| `forced-femtovg-geo` | 333260 | 206772 | 119628 | 349852 |
| `automatic-xvfb-geo` | 109364 | 51768 | 50780 | 140388 |

The automatic unaccelerated path reduced final RSS by 223896 KiB and final anonymous memory by 155004 KiB relative to the same binary forced onto FemtoVG in the same Xvfb environment. This control still includes the new GeoIP mmap implementation; the pre-implementation baseline is the table in the profiling section above.

Reference before/after GeoIP comparison: the pre-implementation heap-loaded software-renderer GeoIP probe ended at 115,060 KiB RSS and 68,592 KiB anonymous. The after-implementation automatic measurement differs by -5,696 KiB RSS and -16,824 KiB anonymous. This is a cross-run reference rather than a same-run control because the harness intentionally maps the files instead of reproducing the old copy.

GeoIP mapping evidence in the automatic variant:

- MMDB mappings: 2
- MMDB resident/file-backed pages: 6908 KiB RSS, 6908 KiB PSS
- MMDB anonymous pages: 0 KiB
- fixture sizes: country 8412283 bytes; ASN 9732632 bytes

Target evaluation: final automatic RSS target <= 112640 KiB and anonymous target <= 61440 KiB. Measured 109364 KiB RSS and 51768 KiB anonymous.

Harness checks:

- PASS: both variants produced exactly 21 samples and final smaps captures
- PASS: automatic Xvfb launch logged conditional software-renderer selection
- PASS: explicit `SLINT_BACKEND=winit-femtovg` remained authoritative in the control
- PASS: both MMDB files were present as file-backed mappings with zero anonymous MMDB pages
- PASS: automatic final memory met the post-profile 110 MiB RSS / 60 MiB anonymous target

These are Linux/Xvfb unaccelerated-display results only. They do not claim the same renderer choice or memory on hardware-accelerated Linux, Windows, macOS, or FreeBSD.
<!-- PF10_EXTERNAL_MEASUREMENT_END -->

## Remaining unexplained memory and caveats

After the two implemented slices, residual idle memory is expected to be dominated by bounded application runtime state, blacklist/FST matcher memory, Slint software-renderer surfaces/font state, allocator retention, small SQLite caches, and ordinary shared-library/file-backed pages. The exact split inside anonymous non-heap mappings is not fully attributable with Massif because allocator arenas and thread/runtime allocations do not carry application semantic labels. The 14.9 MiB blacklist delta is measured, but individual FST-versus-row overhead is not exact. The X11/Wayland renderer probe is deliberately conservative evidence, not a measurement of the GL renderer Mesa actually selects at runtime; a display with direct-rendering evidence that nevertheless falls back to software GL keeps the default Slint renderer unless explicit software-GL environment evidence exists. Xvfb memory does not predict hardware-accelerated desktop memory, and no Windows/macOS/FreeBSD runtime claim is made.
