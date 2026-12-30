# Catalog v3 source research and CAT00 baseline

CAT00 research date: 2026-12-30. This document applies the owner-fixed CAT00
verdict rule exactly; it is a redistribution review for factual catalog fields,
not legal advice and not a judgement about whether the upstream services are
useful. No source data was imported in CAT00.

Fixed verdict rule:

- `usable` = the licence is CC0, MIT, BSD-2, BSD-3, Apache-2.0 or CC-BY-4.0
  and clearly covers the fields Space Net Monitor would take.
- `usable-share-alike` = CC-BY-SA, only into the existing
  `catalog-ccbysa.sqlite`.
- `not-usable` = anything else, any per-item or unclear licence, or any licence
  text that could not be retrieved.

The catalog v3 import rule is narrower than the redistribution permission: even
when a licence permits more, CAT10 may take only factual names, publisher,
homepage, identifiers, and categories. Descriptions are project-authored from
the fixed template rather than copied from any source.

## Verdict summary

| Candidate | Licence result | Verdict | Import target if later used |
| --- | --- | --- | --- |
| Flathub metadata | no single licence; per-repository/per-item or absent | `not-usable` | none |
| AppStream metadata | per-item `metadata_license`; mixed licences | `not-usable` | none |
| Homebrew cask definitions | BSD-2-Clause | `usable` | `catalog.sqlite` |
| winget manifests | MIT | `usable` | `catalog.sqlite` |
| Debian package file lists | no single licence for the Contents indices; package licences are per-item | `not-usable` | none |
| Ubuntu package file lists | no single licence for the Contents indices; package licences are per-item | `not-usable` | none |
| Wikidata structured data | CC0 | `usable` | `catalog.sqlite` |

No candidate was classified `usable-share-alike` in CAT00. The existing
Wikipedia-derived `catalog-ccbysa.sqlite` is unchanged.

## Flathub metadata

Retrieval date: 2026-12-30.

Evidence URLs:

- Flathub requirements: <https://docs.flathub.org/docs/for-app-authors/requirements>
- Flathub MetaInfo guidelines: <https://docs.flathub.org/docs/for-app-authors/metainfo-guidelines>
- Example API record: <https://flathub.org/api/v2/appstream/com.google.Chrome>

The Flathub requirements page says, under “License of contents in Flathub
repository”:

> The use of a specific license is not mandated or required, and including
> a license in the repository is optional. However, submitters and
> maintainers may choose to apply a license if desired. However,
> restrictive licenses must not be used and the general recommendation
> is to use permissive licenses such as MIT, 0BSD, or the Unlicense
> for Flatpak manifests and any other build manifests.

and:

> In the absence of an explicit license, contributors will retain
> their respective copyrights over the contents of the repository.

The MetaInfo guidelines also make the licence item-specific:

> All MetaInfo must have a metadata license tag that is the license of the
> MetaInfo file itself.

The example Flathub API v2 AppStream record retrieved for `com.google.Chrome`
contained `project_license` and `is_free_license` but no `metadata_license`
field. No project licence file was found that licenses the aggregate Flathub
metadata export as one work.

Fields that may be redistributed inside a shipped binary: none under the CAT00
rule. Individual factual fields may sometimes be uncopyrightable or individually
licensed, but the fixed rule rejects per-item or unclear licences rather than
making item-by-item exceptions.

Attribution needed: not applicable because the source is not usable.

Verdict: `not-usable` — per-item/optional licensing and no retrievable licence
covering the aggregate metadata fields.

## AppStream metadata

Retrieval date: 2026-12-30.

Evidence URLs:

- AppStream upstream metadata specification:
  <https://www.freedesktop.org/software/appstream/docs/chap-Metadata.html>
- AppStream project licence file:
  <https://raw.githubusercontent.com/ximion/appstream/769240a66bb0db22500a555c00994740ff4b105a/COPYING>
  (commit pinned for retrieval `769240a66bb0db22500a555c00994740ff4b105a`;
  retrieved file SHA-256
  `20e50fe7aae3e56378ebf0417d9de904f55a0e61e4df315333e632a4d3555d95`)

The project licence file is LGPL-2.1 and begins:

> GNU LESSER GENERAL PUBLIC LICENSE
> Version 2.1, February 1999
>
> Copyright (C) 1991, 1999 Free Software Foundation, Inc.
> <https://fsf.org/>
> Everyone is permitted to copy and distribute verbatim copies
> of this license document, but changing it is not allowed.

That licence covers the AppStream reference implementation project; it does not
clearly license the independently authored metadata fields that distributors
aggregate. The metadata specification is explicit that each metainfo XML file
has its own licence:

> The `<metadata_license/>` tag indicates the content license that you are
> releasing the one metainfo XML file under. This is typically not the same as
> the project license. Omitting the license value will result in the metainfo
> data not being incorporated into metadata collections as used by Linux
> distributions. This tag is required for all metainfo files.

The same section lists currently reviewed metadata licences including `FSFAP`,
`MIT`, `0BSD`, `CC0-1.0`, `CC-BY-3.0`, `CC-BY-4.0`, `CC-BY-SA-3.0`,
`CC-BY-SA-4.0`, several GFDL versions, `BSL-1.0`, `FTL`, and `FSFUL`. This is a
mixed per-item licensing model, not one source licence. Some individual items
may be CC0, MIT, CC-BY-4.0, or CC-BY-SA, but the fixed CAT00 rule rejects a
source whose licence is per-item rather than sorting items by licence in this
research row.

Fields that may be redistributed inside a shipped binary: none under the CAT00
rule.

Attribution needed: not applicable because the source is not usable.

Verdict: `not-usable` — per-item mixed metadata licences; the LGPL project
licence does not clearly cover the metadata fields Space Net Monitor would
take.

## Homebrew cask definitions

Retrieval date: 2026-12-30.

Licence file URL:
<https://raw.githubusercontent.com/Homebrew/homebrew-cask/fb10951a2620aa2c9f747988d009be9d2c2341f9/LICENSE>
(commit pinned for retrieval `fb10951a2620aa2c9f747988d009be9d2c2341f9`;
retrieved file SHA-256
`abd8be86c5738400f30c426bc88d90495b2dcfca9fe20b8d9b925599a55528b0`).

The licence file says:

> BSD 2-Clause License
>
> Copyright (c) 2013-present, Homebrew contributors
> All rights reserved.
>
> Redistribution and use in source and binary forms, with or without
> modification, are permitted provided that the following conditions are met:
>
> * Redistributions of source code must retain the above copyright notice, this
>   list of conditions and the following disclaimer.
>
> * Redistributions in binary form must reproduce the above copyright notice,
>   this list of conditions and the following disclaimer in the documentation
>   and/or other materials provided with the distribution.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
> AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
> IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
> DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
> FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
> DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
> SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
> CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
> OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
> OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

The repository contains the cask definitions as Ruby source files, and the root
licence file has no carve-out for those files. The licence therefore clearly
covers redistribution of the cask definition fields in source and binary forms
when its notice conditions are met.

Fields that may be redistributed inside a shipped binary: all cask definition
fields under BSD-2-Clause, subject to the notice. Catalog v3 should still take
only factual cask tokens, names, homepage URLs, declared application/binary or
bundle/install identifiers, and category-like factual tags when present. It
must not copy `desc` or other prose into catalog descriptions because CAT10
uses project-authored template descriptions.

Attribution needed: binary distributions must reproduce the copyright notice,
the two licence conditions, and the disclaimer in the documentation or other
materials provided with the distribution. For a CAT10 import, the full license
text and “Copyright (c) 2013-present, Homebrew contributors” notice must be
added to the catalog licence payload and the entry/source attribution must
identify Homebrew/homebrew-cask.

Verdict: `usable` — BSD-2-Clause clearly covers the factual cask-definition
fields, with binary notice reproduction required.

## winget manifests

Retrieval date: 2026-12-30.

Licence file URL:
<https://raw.githubusercontent.com/microsoft/winget-pkgs/26f8305eeb3362cf0968b7fb0ca4f1b05a146dc8/LICENSE>
(commit pinned for retrieval `26f8305eeb3362cf0968b7fb0ca4f1b05a146dc8`;
retrieved file SHA-256
`dea9265341829002e2c23a7372393eb2ed6e26085fb623f38a4ba0af833f30a6`).

The licence file says:

> MIT License
>
> Copyright (c) Microsoft Corporation. All rights reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE

The winget community repository consists of the package manifests plus their
schema/documentation and tooling. The root MIT licence covers the repository's
software and associated documentation files without a manifest carve-out. It
therefore clearly covers redistribution of factual manifest fields in a shipped
binary when the copyright and permission notice is included.

Fields that may be redistributed inside a shipped binary: all manifest fields
under MIT, subject to the notice. Catalog v3 should still take only factual
package identifiers, package names, publishers, publisher/package homepage
URLs, tags/categories, installer or apps-and-features identifiers, executable
or service names when explicitly present, and versions only where needed for
provenance. It must not copy descriptions into catalog descriptions because
CAT10 uses project-authored template descriptions.

Attribution needed: include “Copyright (c) Microsoft Corporation. All rights
reserved.” and the MIT permission notice in all copies or substantial portions.
For a CAT10 import, the full license text must be added to the catalog licence
payload and the entry/source attribution must identify microsoft/winget-pkgs.

Verdict: `usable` — MIT clearly covers the factual manifest fields, with the
copyright/permission notice required.

## Debian package file lists

Retrieval date: 2026-12-30.

Evidence URLs:

- Debian repository format, Contents indices:
  <https://wiki.debian.org/DebianRepository/Format>
- Example Contents index:
  <https://deb.debian.org/debian/dists/trixie/main/Contents-amd64.gz>
- Debian package archive introduction:
  <https://www.debian.org/distrib/packages>
- Debian Policy copyright requirement:
  <https://www.debian.org/doc/debian-policy/policy.txt>

The Debian package archive introduction says:

> All packages that are included in the official Debian distribution are
> free according to the Debian Free Software Guidelines. This assures free use
> and redistribution of the packages and their complete source code.

That statement is about packages and complete source code, not a single licence
for the generated Contents index data. Debian Policy instead demonstrates the
per-package licensing model:

> Every package must be accompanied by a verbatim copy of its
> distribution license(s) in the file
> "/usr/share/doc/PACKAGE/copyright".

No project licence file was found that licenses the Debian Contents file lists
as one aggregate work under CC0, MIT, BSD-2, BSD-3, Apache-2.0, CC-BY-4.0, or
CC-BY-SA. Package licensing is per-item even when packages in `main` are
DFSG-free.

Fields that may be redistributed inside a shipped binary: none under the CAT00
rule.

Attribution needed: not applicable because the source is not usable.

Verdict: `not-usable` — no retrievable single licence covering the file-list
fields; licensing is per package/unclear for the generated index.

## Ubuntu package file lists

Retrieval date: 2026-12-30.

Evidence URLs:

- Ubuntu package search/file-list service: <https://packages.ubuntu.com/>
- Example Contents index:
  <https://archive.ubuntu.com/ubuntu/dists/noble/Contents-amd64.gz>
- Ubuntu packaging documentation:
  <https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/debian-directory/>

Ubuntu's packaging documentation says:

> This file gives the copyright information for both the upstream source and
> the packaging. Ubuntu and Debian Policy (Section 12.5) require that each
> package installs a verbatim copy of its copyright and license information to
> `/usr/share/doc/$(package_name)/copyright`.

No project licence file was found that licenses the Ubuntu Contents file lists
as one aggregate work under one of the CAT00-accepted licences. As with Debian,
the package copyright/licensing model is per package even though factual file
paths themselves may have separate database-right or copyright analysis in some
jurisdictions. The fixed rule does not permit relying on that uncertain
analysis.

Fields that may be redistributed inside a shipped binary: none under the CAT00
rule.

Attribution needed: not applicable because the source is not usable.

Verdict: `not-usable` — no retrievable single licence covering the file-list
fields; licensing is per package/unclear for the generated index.

## Wikidata structured data

Retrieval date: 2026-12-30.

Evidence URLs:

- Wikidata licensing policy: <https://www.wikidata.org/wiki/Wikidata:Licensing>
- Wikidata-hosted CC0 text:
  <https://www.wikidata.org/wiki/Wikidata:Text_of_the_Creative_Commons_Public_Domain_Dedication>
- Wikidata data-access guidance:
  <https://www.wikidata.org/wiki/Wikidata:Data_access>

Wikidata is a hosted data project rather than a single source repository, and
this review did not find one repository `LICENSE` file covering the data
exports. The official licensing policy and Wikidata-hosted CC0 text below are
therefore treated as the project's own licence evidence; that adaptation is
recorded in `docs/catalog-decisions.md`.

Wikidata states:

> All structured data (i.e. the main, Property, Lexeme, and EntitySchema
> namespaces) is released into the public domain under Creative Commons Zero.
> Text in other namespaces is copyrighted and available under the Creative
> Commons Attribution-ShareAlike 4.0 License.

The Wikidata-hosted CC0 text says:

> The person who associated a work with this deed has dedicated the work to the
> public domain by waiving all of his or her rights to the work worldwide under
> copyright law, including all related and neighboring rights, to the extent
> allowed by law.
>
> You can copy, modify, distribute and perform the work, even for commercial
> purposes, all without asking permission.

This clearly covers structured factual statements. It does not cover unstructured
text in other namespaces, which catalog v3 must not import.

Fields that may be redistributed inside a shipped binary: structured factual
statements in the main/property data model, limited by CAT10 to software names,
publishers, official/homepage URLs, platform identifiers, and categories or
instance-of/subclass-of facts that can be mapped deterministically. Do not copy
article text, descriptions, or other namespace prose.

Attribution needed: CC0 does not require attribution. Wikidata's data-access
guidance says attribution is appreciated, with examples such as “Data from
Wikidata”. For a CAT10 import, use source attribution “Wikidata contributors”
or “Data from Wikidata” as a courtesy even though it is not a licence
condition.

Verdict: `usable` — CC0 clearly covers structured factual data fields; exclude
non-CC0 unstructured namespaces.

## CAT00 baseline measurements

Measurement date: 2026-12-30 on the Linux development host (Zorin OS 18.2,
kernel `7.0.0-44-generic`, x86_64, 12th Gen Intel Core i5-12500T, 12 online
hardware threads, 16,051,288 KiB MemTotal, rustc 1.99.0). The measured
artifacts are the committed schema-5 catalog files from catalog version 2026-12-22:

| Artifact | Size | Rows/context |
| --- | ---: | --- |
| `crates/snm-app/assets/catalog.sqlite` | 14,172,160 bytes | schema 5; 14,464 entries, 64,144 identifiers, 3 related rows, 725 process entries, 1,577 cloud/app domain entries |
| `crates/snm-app/assets/catalog-ccbysa.sqlite` | 118,784 bytes | schema 5; 36 entries and 36 identifiers |
| total | 14,290,944 bytes | primary plus CC BY-SA artifact |

The primary artifact is therefore below the series 22 MB budget with
7,827,840 bytes of headroom when the budget is interpreted as decimal MB, or
8,896,512 bytes when interpreted as 22 MiB. CAT00 does not choose that unit
interpretation; see `docs/catalog-decisions.md`.

### Measurement method and limits

Measurements used the production `snm_app::catalog::Catalog` API from the
already compiled Linux development library, linked into a temporary harness in
`/tmp`; no repository tooling or production code was added and nothing was
imported. The library was a debug-profile development artifact, not a release
binary. This makes the timing baseline a consistent CAT-series comparison
baseline on this host, not a claim about shipped release performance.

`Catalog::load()` was measured in a fresh harness process for each of 30
sequential runs. Before every run the exact catalog bytes were copied into an
isolated `/tmp` harness layout, `SPACENETMON_DATA_DIR` excluded any imported
catalog, and both copied files were invalidated from the Linux page cache with
unprivileged `posix_fadvise(..., POSIX_FADV_DONTNEED)`. This is cold-process,
cache-invalidated catalog validation/loading rather than a warm-cache repeat;
it cannot model first-boot disk pressure beyond that file-level cache
invalidation. It includes opening and checksum-validating both catalog files.
Lookup measurements were three sequential harness runs. Both measurement
scripts ran inside `.devin/run-capped.sh` under the 4 GiB memory ceiling. Each
run used 240 samples per row after one warm-up hit and miss, so they are
steady-state production lookup timings rather than first-query timings.
Positive keys were fixed production examples (`firefox`, `com.apple.Safari`, and
`www.netflix.com`); misses cycled through generated uncatalogued names. No UI
process LRU was measured.

### Baseline results

Cold-process/cache-invalidated load, 30 runs:

| Metric | Median | p95 | Maximum |
| --- | ---: | ---: | ---: |
| `Catalog::load()` time | 367.116 ms | 415.596 ms | 437.614 ms |
| harness RSS after load/250 ms idle | 8,008 KiB | 8,112 KiB | 8,148 KiB |
| RSS increase across load | 4,568 KiB | 4,676 KiB | 4,696 KiB |

Lookup timings, median of the three run-level values (240 samples per run):

| Lookup kind and case | Median run p50 | Median run p95 |
| --- | ---: | ---: |
| process hit (`lookup_process("firefox", "/usr/bin/firefox")`) | 15.403 µs | 17.095 µs |
| process miss | 64.676 µs | 70.838 µs |
| exe-name hit (`exe_name` = `firefox`) | 14.062 µs | 14.404 µs |
| exe-name miss | 16.874 µs | 18.432 µs |
| bundle-id hit (`com.apple.Safari`) | 13.953 µs | 14.269 µs |
| bundle-id miss | 17.055 µs | 17.331 µs |
| domain hit (`www.netflix.com`) | 199.735 µs | 203.927 µs |
| domain miss | 199.120 µs | 202.812 µs |

The miss path is intentionally included because it exercises more of the
production process/domain fallback logic than an early positive hit. The domain
hit is a suffix hit rather than an exact row for `www.netflix.com`, so it
includes exact-host probes and parent-suffix fallback.

CAT00 did not measure GUI idle RSS. The idle-RSS figure above is the small
catalog-only harness process after 250 ms idle with both catalogs loaded. It is
evidence of catalog memory cost in a minimal process, not application GUI or
daemon idle resource use.
