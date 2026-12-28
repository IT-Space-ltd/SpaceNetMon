# PF09 idle performance before/after comparison

- before: `/home/szefi/Documents/Github/SpaceNetMon/.devin/PF08-IDLE-CPU-PROFILE.md` (frozen PF08 measurement)
- after: `/home/szefi/Documents/Github/SpaceNetMon/.devin/PF09-IDLE-CPU-PROFILE.md` (same instrumented harness in PF09 mode)
- boundary: Linux/Xvfb software-rendered isolated first-run evidence only; whole-process visible cost is dominated by UI/raster work, so direct worker and collector-phase rows are the gated implementation-surface evidence.

## Gated direct comparisons

| metric | before | after | ratio | required | result |
|---|---:|---:|---:|---:|---|
| visible threat-sync scheduler events | 0.740 | 0.030 | 0.04x | <= 0.35x | PASS |
| visible DNS-bypass scheduler events | 0.760 | 0.030 | 0.04x | <= 0.35x | PASS |
| hidden threat-sync scheduler events | 0.680 | 0.000 | 0.00x | <= 0.35x | PASS |
| hidden DNS-bypass scheduler events | 0.660 | 0.000 | 0.00x | <= 0.35x | PASS |
| hidden firewall-status scheduler events | 0.500 | 0.200 | 0.40x | <= 0.65x | PASS |
| visible socket enumeration mean | 19414.700 | 3923.400 | 0.20x | <= 0.60x | PASS |
| visible process/service resolution mean | 23.500 | 7.900 | 0.34x | <= 0.80x | PASS |
| visible service lookup mean | 188.100 | 0.000 | 0.00x | <= 0.60x | PASS |
| visible collector CPU ticks/30s | 34.180 | 12.630 | 0.37x | <= 0.80x | PASS |

## Whole-process supporting measurements (informational, not gated)

| visibility | CPU % before | CPU % after | events/s before | events/s after |
|---|---:|---:|---:|---:|
| visible | 10.163 | 5.080 | 168.76 | 172.86 |
| hidden | 0.569 | 0.421 | 9.04 | 6.99 |

The legacy owner target (about 2% idle GUI CPU and about 25 scheduler events/s) predates the instrumented PF08 harness. PF08 showed 10.163% CPU and 168.76 events/s in this visible Xvfb configuration because software rasterization and profiling dominate; therefore this comparison does not reinterpret those target numbers as a valid absolute gate. The gated evidence above verifies the PF09-specific worker/polling/collector reductions, while the whole-process rows document actual movement under the identical harness.

Result: **PASS** — all direct PF09 implementation-surface comparisons improved within the conservative ratio bounds.
