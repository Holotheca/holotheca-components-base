# vendored zstd (pinned 1.5.6)

Holotheca vendors the upstream **Zstandard 1.5.6** C sources so block codec 1
(`holo_chunk_write_ex(..., HOLO_CHUNK_CODEC_ZSTD)` / `holo_zstd_compress`) and
the volume reader can compress/decompress **offline**, with no system library
and no network access at build or run time. Verified by WP02/B01.

- Upstream: <https://github.com/facebook/zstd>, tag **`v1.5.6`**
  (<https://github.com/facebook/zstd/releases/tag/v1.5.6>).
- Version pin: `lib/zstd.h` defines `ZSTD_VERSION_MAJOR 1`,
  `ZSTD_VERSION_MINOR 5`, `ZSTD_VERSION_RELEASE 6`
  (`ZSTD_VERSION_STRING "1.5.6"`); `tests/fixtures/codec-matrix.json` pins the
  same string and `test_set_codec.c` asserts it equals
  `ZSTD_versionString()` of the linked library.
- License: **BSD-3-Clause** ("BSD License / For Zstandard software",
  Copyright (c) Meta Platforms, Inc. and affiliates). `LICENSE` is the upstream
  file, kept verbatim. No other license is added by Holotheca.
- Vendored subset: `lib/` only — the public headers plus the 25 C translation
  units needed for the one-shot compress/decompress path and the shared
  common/decompress tables. Upstream `tests/`, `examples/`, `programs/`,
  `contrib/`, `build/` and the legacy/experimental APIs are not vendored.
- Integrity: `VENDOR.sha256` lists `sha256  relative-path` for every vendored
  source/header/license file (62 files, 1,912,335 bytes). The manifest itself
  is not listed; `README.md` is not listed. Recompute with
  `python -B repos/holotheca-spec/tests/check_volume_set.py --fixture`
  (also checks the 1.5.6 macros, the BSD license text and the codec matrix).
  Manifest SHA-256: `e14b2c902c4534364aa27b908aaedb7d9ee8cf870fdbc7361c11d36acb0095cf`.
- Provenance note: the tree was vendored before WP02 (ADR-0017, next-12 §5);
  The upstream tarball was not re-fetched. The manifest above pins
  the exact bytes that are built.
- Build integration (offline, same 25 files in all three places):
  - `repos/holotheca-components-base/build.zig` — `zstd_files` array compiled
    into `lib`, every C test and `zstd-tests`;
  - `repos/holotheca-core/build.zig` — `zstd_files` (paths under
    `vendor/zstd/`) compiled into the core/test/bench modules; include paths
    `vendor/zstd/lib` and `vendor/zstd/lib/common`;
  - `repos/holotheca-cli/build.zig` — the same list compiled into the binary.
  - The 14 holo-* component sources stay identical in the three build files and
    are checked by `holotheca-dev/scripts/check-contract.ps1`.
- Public wrapper API (`include/holo/set.h`): `holo_zstd_compress`,
  `holo_zstd_decompress`, `holo_zstd_compress_bound`; one-shot buffers with
  capacity checks. The block format uses level 3 and one independent frame per
  entry (docs/volume-set-v1.md §3).
