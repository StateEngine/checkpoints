# Dependency policy

Checkpoints keeps its dependency list short on purpose. The tool's job is to
hold the only copy of someone's work and to delete files on request, so every
line of third-party code is code that can lose data or leak a key. The original
JavaScript implementation was zero-dependency; this workspace keeps that
discipline wherever it can, and records a reason wherever it cannot.

**The rule:**

> A dependency must reduce risk or substantial complexity, be narrowly scoped,
> be permissively licensed, be pinned by the committed lockfile, and be governed
> by a compatibility test.

Being listed below does not pre-approve anything. Before adding a dependency,
add a record here containing:

- why it reduces risk (what we would otherwise write by hand, and why that is
  worse);
- direct and transitive packages, and their licences;
- unsafe usage, in the crate and in its dependencies;
- maintenance and security history;
- the enabled features (always `default-features = false` unless a default is
  needed);
- the governing test: the test that fails if the crate misbehaves;
- the removal boundary: the one module or seam whose deletion removes the
  dependency.

Also: workspace-level versions live in the root `Cargo.toml`
`[workspace.dependencies]`; `Cargo.lock` is committed; internal crates depend on
each other by path only. Licence and advisory scanning (`cargo deny`,
`cargo audit`) is not yet part of CI; adding it is welcome and does not need a
record here.

## In production

| Crate | Why it reduces risk | Governing test |
|---|---|---|
| `sha2` 0.10 (no default features) | Portable content-hash fallback and ENV crypto; also the independent cross-check for the accelerated backend. Hand-rolled SHA-256 would be a larger risk. | `checkpoint-format/src/canonical.rs :: sha256_hex_matches_known_vector`; `checkpoint-format/src/sha256.rs` compatibility and portable-vector tests |
| `ring` 0.17.14 (no default features; x86-64 Linux/Windows only) | Native SHA-256 acceleration without maintaining custom assembly. The larger native dependency surface is recorded below. | `checkpoint-format/src/sha256.rs` streaming/one-shot and clone tests; `checkpoint-store/tests/idempotency_above_cap.rs`; real save/diff and store read-back tests |
| `windows-sys` 0.59 (Windows only) | Hand-rolled Win32 declarations are a bigger risk than Microsoft's maintained bindings. | `checkpoint-fs/tests/windows_leg.rs` (run on Windows only) |
| `rustix` 1.1 (Unix only, features `fs`, `process`, `system`) | `renameat2(RENAME_NOREPLACE)` and `openat2(RESOLVE_NO_XDEV)` are the kernel primitives that close the check-then-rename overwrite race and the mount-crossing race; path-based emulation is not safe. | `checkpoint-fs/tests/removal_witness.rs`, `checkpoint-fs/src/rooted/tests.rs :: inner_bind_mount_is_refused_by_the_kernel`, `checkpoint-cli/tests/ws_reclaim_mounts.rs` |
| `nix` 0.32 (macOS only, no default features, feature `user`) | The safe `User::from_uid` wrapper queries the system account database for home-store discovery. It replaces a direct `getpwuid_r` FFI call that the unsafe policy forbids. | `checkpoint-fs/src/account.rs` and `checkpoint-cli/tests/macos_scope.rs` (native macOS only) |
| `unicode-normalization` 0.1 (no default features) | Canonical decomposition for APFS restore name comparison. Hand-maintaining Unicode decomposition tables would risk missing aliases. | `checkpoint-fs/src/apfs.rs`, `checkpoint-fs/tests/name_semantics.rs`, `checkpoint-fs/tests/macos_name_admission.rs` |
| `aes-gcm` 0.10 (features `aes`, `alloc`) | Hand-rolled AES-GCM is a bigger risk than the RustCrypto AEAD. | `checkpoint-integrity/src/crypto/tests.rs :: gcm_nist_zero_vector_seal_and_both_opens`, `seal_and_legacy_open_agree_on_randomized_material`; `checkpoint-integrity/tests/crypto_seal.rs` |
| `hkdf` 0.12 | Same reasoning for HKDF-SHA256 (RFC 5869). | `crypto/tests.rs :: hkdf_rfc5869_case1_both_implementations`, `hkdf_matches_legacy_on_random_material` |
| `scrypt` 0.11 | Same reasoning for scrypt (RFC 7914). | `crypto/tests.rs :: scrypt_rfc7914_empty_both_implementations`, `scrypt_rfc7914_password_both_implementations`, `scrypt_store_defaults_match_between_implementations` |
| `base64` 0.22 (feature `std`) | The envelope wire encoding; a thin compatibility shim sits over the crate's engine. | `checkpoint-integrity/src/b64.rs` unit tests; both directions of `crypto_seal.rs` |
| `getrandom` 0.2 (feature `std`) | OS randomness cannot honestly be self-implemented without FFI. Used for envelope salts and nonces, staging-name suffixes and the KDF salt. Failure is typed and fails closed: there is no deterministic fallback. | `checkpoint-integrity/src/envelope/tests.rs :: every_seal_gets_a_fresh_salt_and_nonce`; `checkpoint-store/tests/entropy_seam.rs :: failing_entropy_refuses_the_kdf_salt_draw_typed` |
| `zeroize` 1.x (feature `alloc`) | Key material is scrubbed on drop; not reliably achievable in safe std. | Indirect only: see the note below. |
| `subtle` 2.6 | Reviewed constant-time comparison for the one exported secret-compare seam. | `crypto/tests.rs :: same_secret_constant_time_semantics`; `envelope/tests.rs :: same_secret_compares_in_constant_time_semantics` |
| `cap-std` 3 (Linux) | **Not used by any production path.** A second, independent containment backend that the containment tests compare the production backend against. It is compiled on Linux because the comparison module lives in `checkpoint-fs`; moving it behind a dev-only feature is a welcome cleanup. | `checkpoint-fs/tests/cap_eval.rs` |

Locked versions at the time of writing: sha2 0.10.9, aes-gcm 0.10.3, hkdf
0.12.4, scrypt 0.11.0, base64 0.22.1, getrandom 0.2.17, zeroize 1.9.0, subtle
2.6.1, rustix 1.1.4, nix 0.32.0, windows-sys 0.59.0, cap-std 3.4.6. All are MIT or Apache-2.0
(subtle: BSD-3-Clause).

### Per-dependency notes

**Read-only Git reader baseline (`sha1-checked` 0.10.0, `miniz_oxide` 0.8.9,
`adler2` 2.0.1).** The following `sha1-checked` record describes the comparison
baseline. The isolated prototype now uses the source-reviewed `sha1dc` 0.1.5
production edge recorded below, with `sha1-checked` retained as a dev-only oracle;
`miniz_oxide` and `adler2` are unchanged. These remain candidate reader
dependencies, and `checkpoint-gitread` now supplies optional informational HEAD metadata to
workspace saves (the opt-in linked eligibility prototype that also used it is
archived at tag `archive/prototypes-2026-11-02`). This record documents the resolved code;
it does not approve the reader for deletion decisions. Resource accounting,
performance, platform qualification and collision-refusal qualification remain admission
work (H104/H105). No dependency version or feature is changed by this record.

- `sha1-checked` 0.10.0 supplies Git-compatible SHA-1 with detection of its
  supported known disturbance-vector attacks. Maintaining that research and
  implementation ourselves would add substantial cryptographic risk. The exact
  direct requirement is `=0.10.0`, `default-features = false`: optional `oid`,
  `std`, and `zeroize` are off. The wrapper explicitly enables detection, disables
  alternative-digest computation (`safe_hash(false)`), and accepts only
  `CollisionResult::Ok` after `try_finalize`, including padding. Both `Collision`
  and `Mitigated` refuse with `gitread/hash-collision`; no ordinary-backend retry.
  Public `sha1`, `hash_object`, and `ObjectHasher::finish` now return `Result`.
- New direct package `sha1-checked` 0.10.0 is MIT OR Apache-2.0. Its normal
  dependencies are `digest` ^0.10.7 (upstream defaults on) and ordinary `sha1`
  ^0.10.6 (defaults off, `compress` on). Ordinary `sha1` 0.10.7 remains in the
  closure; replacing the direct edge does not remove it. Existing resolved hash
  transitives remain `cfg-if` 1.0.4, `cpufeatures` 0.2.17, `digest` 0.10.7,
  `block-buffer` 0.10.4, `crypto-common` 0.1.7, `generic-array` 0.14.7,
  `typenum` 1.20.1, and build-only `version_check` 0.9.5; applicable AArch64
  targets add `libc` 0.2.189. Licences remain MIT OR Apache-2.0 except
  `generic-array` (MIT); `version_check` spells its dual licence
  `MIT/Apache-2.0`. Workspace feature unification additionally enables existing
  `digest/mac` and `digest/subtle` (`subtle` 2.6.1, BSD-3-Clause).
- The new package has inline state with no heap allocation, C/assembly, native
  library or build script. It contains one unsafe block-layout cast in
  `src/lib.rs:187`, from digest GenericArray blocks to `[u8; 64]` blocks on
  the stated identical-layout invariant. Its compression and bitcondition
  implementation is safe Rust. Existing transitive unsafe remains: `sha1`
  block casts and CPU intrinsics, `cpufeatures` detection/OS calls,
  `block-buffer`/`generic-array` pointer/layout/initialization operations, and
  applicable `libc` FFI. `digest`, `crypto-common`, and `typenum` forbid unsafe;
  `cfg-if`/`version_check` have no packaged Rust unsafe. This is a source-surface
  review, not a complete safety audit. The reader still forbids unsafe.
- Maintenance/security review on 2026-10-23: the exact published archive
  SHA-256 `89f599ac0c323ebb1c6082821a54962b839832b03984598375bff3975b804423`
  matches crates.io; packaged VCS is
  `e766aecfe34f29a5628fa9047775b2eb8e713aa9`. The stable release dates from
  2024-03-27, is not yanked, and RustCrypto's repository is active, including
  sha1-checked path changes in October 2026. A newer prerelease exists; none is
  substituted here. Activity does not establish backport support or an audit.
  Fresh RustSec database source snapshot
  `84d943a6deeb8cc6c6f632531aaf4f1c62275239` has no advisory record for the
  new package or its listed hash closure except generic-array's
  RUSTSEC-2020-0146, patched since 0.13.3 (resolved 0.14.7 is unaffected).
  This dated source lookup is not a whole-workspace resolved advisory scan.
  [Package/source](https://docs.rs/crate/sha1-checked/0.10.0/source/),
  [maintainer](https://github.com/RustCrypto/hashes),
  [RustSec](https://github.com/RustSec/advisory-db).
- Governing tests in `hash::tests`: independent ordinary known vectors, Git
  object IDs, streaming and padding/chunk boundaries; published SHA-mbles
  detector inputs in `tests/data/hash-collision` refuse with the typed reason;
  both detected result variants refuse before bytes are exposed. These inputs
  are not colliding Git objects. Existing real-Git differential and corrupt-tree
  tests remain. Detection does not establish general SHA-1 collision resistance,
  authenticate content or scrub every object. Metadata existence/stat/empty-blob
  shortcuts may bypass hashing; packed intermediate objects are not each
  independently verified. H105 remains OPEN pending qualification and reader
  admission. No destructive caller is added and H104 is unchanged.
- Removal seam: `checkpoint-gitread/src/hash.rs` plus the manifest edge removes
  this direct detector dependency. All production hashing sites propagate
  typed refusal before digest equality/identity use. Replacing this fallible
  seam must preserve that refusal contract and ordinary Git output bytes.
  Staged comparison now merges validated stored tree entries directly with the
  index; it no longer computes synthetic index-tree IDs. The remaining sites
  check index and pack-index checksums, returned objects, file bytes and symlinks.

**Isolated reader experiment: `sha1dc` 0.1.5.** This is a source-reviewed
replacement candidate for the preceding `sha1-checked` backend at reader
`8b918da98f44be974b31245d0bb445a8a669bf95`. It is authorized only for an
isolated prototype and comparison. It is not reader admission, H105 closure, or
qualification of a new detector. This record precedes the experimental manifest
edge; no build, test, profile, or resolved-graph scan was run for this review.

- Why consider it: it implements the same published disturbance-vector
  collision-detection approach with generated scalar/SIMD filters and Rust
  compression backends. Reusing that work avoids writing a second detector or
  custom intrinsics ourselves. The narrower public API supports the existing
  fallible `hash.rs` seam without changing callers. Whether this reduces enough
  measured cost to justify another cryptographic implementation remains an
  experiment; upstream throughput tables are not Checkpoints results.
- Exact released source: the latest non-yanked registry version observed on
  2026-10-23 is **0.1.5**, published 2026-09-28T20:19:45Z. Its archive SHA-256 is
  `c5b0ebf6537e3e8db8bb7d21ecb6d7399738c953c757945c6b95e46c4e95df7b`,
  matching crates.io metadata. Packaged VCS and tag `v0.1.5` both identify
  `426b4afded49bf0a40c787d2ea58108ba6153764`; every packaged `src/` and
  `tests/` file was byte-compared with that commit without differences. Registry
  trusted-publishing metadata identifies repository `srijs/sha1dc`, that SHA,
  and GitHub release run `36477795168`. GitHub reports a verified release
  commit; this review did not independently verify its signature. The initially
  suggested 0.1.0 is older and is not substituted for this source.
  [Registry metadata](https://crates.io/api/v1/crates/sha1dc/0.1.5),
  [exact source/tag](https://github.com/srijs/sha1dc/tree/v0.1.5),
  [release run](https://github.com/srijs/sha1dc/actions/runs/36477795168).
- Proposed production edge: `version = "=0.1.5"`,
  `default-features = false`, `features = ["std"]`. The explicit `std`
  feature is needed for runtime CPU detection; disabling defaults alone would
  lose runtime AVX2/SHA selection unless the compiler globally enabled those
  features. Do not add global target-feature flags to compensate. There are
  **no normal or build dependencies** in the released manifest, and
  `build = false`. License: MIT OR Apache-2.0; packaged MIT notices include
  Stevens, Shumow, and Reis. Upstream's own tests name dev-only `hex-literal`
  ^1, `quickcheck` ^1 (defaults off), and `sha1` ^0.11. They are not new
  production dependencies of this edge. The prototype may retain pinned
  `sha1-checked` 0.10.0 as a dev-only comparison oracle; its closure and licenses
  remain as recorded above. Inspect the actual lockfile/feature graph and run
  the license/advisory checks after the prototype resolves, rather than treating
  this manifest inspection as a scan of a future graph.
- Unsafe/build/generated surface: the production crate is Rust, with no C,
  assembly source, native library, FFI, or consumer build script. It is not
  unsafe-free. `src/mem.rs` wraps bounded unaligned vector loads/stores;
  x86/SHA-NI/ARMv8 compression and UBC dispatch contain unsafe calls into
  feature-specific functions. Eligibility uses compile-time target guarantees
  or `std::arch` detection. Scalar/SSE2/AVX2/NEON UBC modules are checked-in
  generated Rust. The separate VCS `codegen` and fuzz packages do have build
  scripts, C FFI and `cc` dependencies, but are not built by the consumer
  package. Their C reference is the MIT-licensed
  `sha1collisiondetection` submodule at
  `a06f1adbe5522f3c939cd6a3f13d5ec7f4c1a988`; generated test rules retain that
  provenance. Regeneration/reference validation is a distinct review control,
  not something silently executed during a library build. This is a source
  inventory, not a complete unsafe or cryptographic audit.
- API/refusal contract: public `Hasher::new()` always enables detection;
  `update(&[u8])` retains a sticky detection flag. `finalize()` compresses final
  padding block(s) **before** deciding `Result<Digest, Collision>`. Only
  `Ok(digest).to_bytes()` may produce Git bytes. `Err(Collision)` contains the
  ordinary colliding digest; neither that `digest()` accessor nor the separate
  mitigating hasher may supply identity/equality evidence. Map every detection
  to existing `Reason::HashCollision` with its fixed allocation-free message;
  do not retry an ordinary backend. Checking `collision_detected()` before
  finalization is insufficient. Ordinary successful output is standard SHA-1;
  Git's existing object header and all fallible public wrapper signatures stay
  unchanged. Production should not depend on the hidden, explicitly non-semver
  builder controls used to force test paths.
- Dispatch/platform boundaries: released 0.1.5 contains the SSE2 compression
  introduced in 0.1.4. On the profiled Xeon 8160 (AVX2, no SHA-NI), source
  selection is SSE2 compression plus runtime AVX2 UBC filtering with `std`.
  On an x86-64 host without AVX2 the UBC filter uses SSE2; SHA-capable hosts
  select SHA-NI (with an additional AVX choice where available). Other targets
  have a portable scalar path, with ARMv8/NEON where qualified by target/CPU.
  The hidden test-only `internal_scalar_backend()` forces both compression and
  filtering scalar. No Windows-specific native library is required: x86-64
  MSVC/GNU use the same architecture dispatch. Upstream's tagged CI declares
  native Windows jobs, but x86 Windows jobs do not pin an expected backend;
  they do not prove this reader's native Windows dispatch or performance.
  [Dispatch](https://github.com/srijs/sha1dc/blob/v0.1.5/src/block/backend.rs),
  [tagged CI](https://github.com/srijs/sha1dc/blob/v0.1.5/.github/workflows/ci.yml).
- Maintenance/security/testing limits: repository creation is 2026-09-14 and
  first release 2026-09-20; six 0.1.x releases through September 28 include
  substantial compression, recompression, buffering, and generator changes.
  Activity continues in October, but this is a young implementation, not a
  maturity-equivalent replacement for the existing detector. Tagged upstream
  tests include known vectors, runtime/scalar comparison, generated filters
  compared with C-derived rules, and differential fuzzing against pinned C.
  The release CI and subsequent runs at that SHA report success. This review
  did not rerun them, reproduce code generation, or inspect fuzz artifacts.
  Published archives omit SHAttered PDFs and corresponding tests may skip;
  SHA-mbles and the reduced-round fixture are included. Reduced-round detection
  is off by default and must not be confused with full-SHA-1 qualification.
  RustSec source tree `84d943a6deeb8cc6c6f632531aaf4f1c62275239` has no
  `sha1dc` advisory directory; that dated name lookup is not a resolved audit
  or evidence of an independent cryptographic audit. The exact release's
  Cascade Lake benchmark uses `sha1-checked` 0.11.0-rc.0, not our pinned 0.10.0;
  its claimed gain is not a prediction for the Xeon 8160 or this reader.
- Governing controls required before adoption: retain existing `hash::tests`
  independent ordinary/Git vectors, padding/chunk/header boundaries and typed
  SHA-mbles refusal. Add runtime-versus-forced-scalar and pinned 0.10.0 detector
  differential tests for ordinary inputs, known attacks with identical suffixes,
  split updates, cloning/reset, and finalization. Independently exercise generated
  DV masks and both recompression starting points against the pinned C reference;
  include the omitted SHAttered data with explicit missing-fixture refusal.
  Prove the selected SSE2/AVX2 path on the actual Linux host and selected paths on
  native Windows, plus scalar and non-AVX2 controls; a silently skipped backend
  is not coverage. Refusal-bypass mutations and public hashing-caller controls
  must fail, including padding-time detection; raw collision files are not
  colliding Git objects after adding an arbitrary object header. Preserve the
  allocation-free failure path, verify actual state/stack/heap behavior and
  changed container admission sizes, then run the same validated real-repository
  benchmark against exact pinned 0.10.0. Keep correctness and release performance
  receipts separate; no current result grants these controls.
- Removal boundary: `checkpoint-gitread/src/hash.rs`, its governing tests and
  manifest edges. The wrapper must keep ordinary Git digest bytes and the
  existing typed failure API, so replacing this experiment does not require a
  production caller migration. No limits, cache policy, shortcuts, workspace
  operation caller or destructive authority changes as part of this experiment.

- `miniz_oxide` decodes zlib streams in loose objects and pack entries;
  hand-writing an untrusted-input DEFLATE decoder would create substantially
  more parser and decompression risk. The declared and resolved feature is
  exactly `with-alloc`, with defaults disabled. `std`, `simd`, `serde` and
  `rustc-dep-of-std` are off. The dependency includes a compressor in its source
  surface; production calls only the bounded inflater, while test fixtures use
  the compressor. No C library, external decompressor or build script is added.
- Direct `miniz_oxide` 0.8.9 is MIT OR Zlib OR Apache-2.0. Its only enabled
  external transitive is `adler2` 2.0.1 (0BSD OR MIT OR Apache-2.0), with defaults
  disabled and no features or dependencies enabled. Both crates forbid unsafe.
  The optional unsafe SIMD checksum dependency is not enabled. Both provide an
  MIT licence option accepted by the external-package licence scan.
- Maintenance/security: the [miniz_oxide release documentation](https://docs.rs/crate/miniz_oxide/0.8.9)
  describes a safe-Rust miniz port and the replacement of archived `adler` by
  [`adler2`](https://docs.rs/crate/adler2/2.0.1). The latter is the maintained
  fork recommended by [RUSTSEC-2025-0056](https://rustsec.org/advisories/RUSTSEC-2025-0056.html);
  that advisory names `adler`, not the resolved `adler2`. Newer upstream codec
  releases exist; this record neither upgrades nor claims 0.8.9 is latest.
- Governing tests: `odb::tests::inflate_round_trip`,
  `inflate_rejects_truncation_and_bit_flips` and
  `inflate_bomb_is_refused_without_materialising` exercise the wrapper.
  `tests/refusals.rs::{a_delta_chain_within_the_limit_resolves_and_verifies,
  a_pack_entry_that_expands_past_its_declared_size_is_a_bomb,
  a_loose_object_that_expands_past_the_cap_is_a_bomb}` govern public object
  reads. Adler-32 is governed indirectly by the zlib wrapper's checksum and
  corruption handling, not an independent Checkpoints Adler-32 test. Round trips
  use the same codec for fixture encoding; Git-generated differential fixtures
  provide the independent decoder comparison. Removal seam: the reader's
  packed decoder in `src/odb/packed.rs`, private loose decoder in `src/odb/loose.rs`,
  and manifest edge remove both `miniz_oxide` and `adler2`. The per-stream output
  cap does not establish a whole-reader memory bound; see the reader README.

Verification on 2026-10-23 UTC at reader baseline `a651e8d`: `cargo metadata
--locked --offline` and `cargo tree --locked --offline -p checkpoint-gitread
--edges normal,build,features` supplied versions/features; packaged sources
supplied licences and unsafe notes. `cargo deny` 0.20.2 fetched RustSec and
`cargo deny --locked --offline --config <external-scan-config> check advisories
licenses` exited 0 with `advisories ok, licenses ok`, with no warnings, against
database revision `f7b2f6bc663452200bbe639ebb75e0c762b3422b`. The licence config
excluded private workspace crates and allowed MIT, Apache-2.0, ISC,
BSD-3-Clause and Apache-2.0 WITH LLVM-exception; there were no advisory ignores.
There were no advisory records under `sha1`, `miniz_oxide` or `adler2` at that
revision. This is a dated database check, not proof of no vulnerability.
`cargo audit` is not installed and was not run. Governing tests listed above
identify the required compatibility checks; this documentation change does not
claim a fresh runtime test run.

**Content SHA-256 backend (`ring` 0.17.14).** This record covers content hashing
only, not permission to migrate ENV cryptography. `ring` supplies
the maintained native SHA-256 implementation and runtime CPU dispatch that we
would otherwise have to write and maintain ourselves. Its larger native crypto
surface is a deliberate dependency cost, even though only `digest::SHA256` is
called. The format remains SHA-256 over exactly the caller's bytes. There is no
metadata cache authority, tree hash, or canonical serialization change.

- Enabled only in `checkpoint-format` on x86-64 Linux and Windows, the targets
  qualified on real hosts. `default-features = false`, with no optional features.
  Other targets, including macOS and AArch64, retain the existing `sha2`
  implementation pending their own native-backend qualification. No global target flags,
  OpenSSL installation, or external dynamic crypto library is required. Native
  builds require a C compiler and assembler/linker (GCC/Clang plus binutils,
  or Visual Studio C++ tools for MSVC). A native build failure
  fails the build; portable fallback is selected by target, not by a failed build.
- Direct package `ring` 0.17.14: Apache-2.0 AND ISC (plus MIT/Apache-2.0
  once_cell-derived code notices). Native C/assembly comes largely from
  BoringSSL. Its Rust/native FFI, CPU detection, pointer operations, native
  compression and internal synchronization contain unsafe code; the workspace
  wrapper remains `forbid(unsafe_code)`. Unused algorithms remain in the
  dependency's source/build surface and must not be described as audited away.
- Transitives: `untrusted` (ISC), build-only `cc`, `find-msvc-tools`, `shlex`
  (each MIT OR Apache-2.0), and already-admitted `cfg-if`, `getrandom`, `libc`.
  Locked additions: `ring` 0.17.14, `untrusted` 0.9.0, `cc` 1.9.0,
  `find-msvc-tools` 0.1.15, `shlex` 2.0.1, `windows-sys` 0.52.0. Existing
  locked package versions are unchanged. The lock includes ring's conditional
  AArch64 Windows edge to `windows-sys` 0.52 (MIT OR Apache-2.0) and the existing
  `windows-targets` packages; this workspace does not enable ring on AArch64.
  Expanding to Windows AArch64 would also require Clang and separate evidence.
  `untrusted` contains no unsafe;
  `cc` uses scoped unsafe for its internal once-cell; `find-msvc-tools` uses
  Windows FFI/COM/registry unsafe on Windows build hosts; `shlex` uses unchecked
  UTF-8 conversion preserving its string-tokenizer invariant. Existing
  `getrandom`, `libc` and Windows binding unsafe stays as documented above.
  Neither `cc`'s optional parallel/jobserver features nor ring's default
  allocation and `/dev/urandom` fallback features are requested.
- Maintenance/security: RustCrypto's alternative `sha2-asm` repository is
  archived and its locked source rejects all Windows targets, so it is not
  admitted. `ring`'s maintenance-hiatus advisory RUSTSEC-2025-0007 was withdrawn;
  RUSTSEC-2025-0010 applies only before 0.17; AES panic advisory
  RUSTSEC-2025-0009 is patched at 0.17.12. The whole resolved graph must also
  pass a fresh advisory/license scan before this candidate can be admitted.
  On 2026-10-23 UTC, `cargo deny --locked check advisories` reported no errors
  or warnings against RustSec database revision
  `640bf5a9f06e66d8721e8772766531fe77c8630d`. A separate external-package
  license scan accepted all licenses with no errors/warnings (unpublished
  workspace crates excluded; MIT, Apache-2.0, ISC, BSD-3-Clause and
  Apache-2.0 WITH LLVM-exception permitted).
  Upstream: <https://github.com/briansmith/ring>, source/tag and security
  notices: <https://docs.rs/crate/ring/0.17.14/source/> and
  <https://rustsec.org/advisories/RUSTSEC-2025-0009.html>.
- Governing tests: `checkpoint-format::sha256::tests::
  content_sha256_matches_rustcrypto_at_block_and_read_boundaries` cross-checks
  one-shot and streaming digests against the existing independent backend on
  unaligned inputs and SHA/read/padding boundaries. The same host suite also
  compiles and directly exercises the portable fallback against known vectors,
  and checks cloned prefix streams with independent suffixes. Existing known-vector,
  store read-back and `idempotency_above_cap` tests continue to govern persisted
  content addresses. CLI `mapped_capture` and `capture_dedup` retain the fresh
  content and corrupt-store behavior on the real save/diff path.
- Removal boundary: `checkpoint-format/src/sha256.rs` and the one target
  dependency block. Replacing that seam's implementation with `sha2` removes
  ring without changing callers, canonical bytes, or store digests. `sha2`
  remains required for ENV HKDF/scrypt, portability, and test cross-checks.

**The ENV crypto set** (`aes-gcm`, `hkdf`, `scrypt`, `base64`, `getrandom`,
`zeroize`, `subtle`) is admitted together because the pieces carry one wire
protocol: the sealed-value envelope that protects ENV capture. The removal
seam for all of them is the `checkpoint-integrity::crypto` module (plus `b64`
for base64); deleting that module deletes every one of these edges. A hand-rolled
implementation of each primitive is kept **in tests only**, as an independent
cross-check against the crate (the "legacy" implementations in the test names).

- `aes-gcm`: carries seal and open with a pinned tag length. Transitives: `aead`,
  `aes`, `cipher`, `ctr`, `ghash` (and `polyval`), `subtle`. The crate itself
  forbids unsafe; the SIMD backends of `aes` and `polyval` contain reviewed
  intrinsics-only unsafe, unreachable on targets without those accelerations.
  RustCrypto-owned.
- `hkdf`: the per-entry key derivation. Transitives: `hmac` and the shared
  `digest`. Forbids unsafe.
- `scrypt`: passphrase stretching for human-supplied key material. Transitives:
  `pbkdf2`, `salsa20`, and the shared `sha2`. No unsafe in its own sources. It
  allocates about 128 * r * N * p bytes, which is 32 MiB at the store defaults
  (N = 32768, r = 8, p = 1).
- `base64`: no dependencies; forbids unsafe.
- `getrandom`: the unsafe is the syscall boundary itself (`getrandom(2)`), small
  and widely reviewed. Transitives: `cfg-if`, `libc` (Unix).
- `zeroize`: small scoped unsafe (volatile writes and fences) to defeat
  dead-store elimination. **Honesty note:** zeroization cannot be observed from
  safe tests, so this dependency is governed indirectly, by the full seal and
  open tests (a broken wrapper would fail them) and by review, not by a runtime
  assertion.
- `subtle`: confined to one seam; the GCM tag check itself needs no manual
  comparison because `aes-gcm` does it internally. Two small unsafe blocks inside
  the constant-time primitives.

**`windows-sys`** is the FFI surface itself. It is consumed only inside
`checkpoint-fs/src/windows_impl.rs`, which is the crate's single scoped-unsafe
module ([`FS-THREAT-MODEL.md`](FS-THREAT-MODEL.md) §6). Features: exactly
`Win32_Foundation`, `Win32_Storage_FileSystem`, `Win32_System_IO`,
`Win32_System_Kernel`, `Win32_System_Threading`, `Wdk_Foundation`,
`Wdk_Storage_FileSystem`. Transitives: `windows-targets` and the per-architecture
target crates. Microsoft-owned and continuously published. Removal boundary:
delete `windows_impl.rs` and the `cfg(windows)` dependency block; the
`DirHandle` trait is the seam.

**`rustix`** is direct only in `checkpoint-fs` (it was already in the lockfile
transitively). Features `fs`, `process` and `system`: `system` is for the node name
(`uname(2)`) that identifies the host in a store lock's owner stamp on Unix
systems other than Linux; `process` is for `kill(pid, 0)` (the lock owner
liveness probe there), for the effective user id
that the CLI uses to find the account's home directory in the passwd database
(store discovery must not trust `$HOME` alone; see `docs/CLI.md`), and for the
SIGKILL that `ckpt` sends itself at an armed test crash point
(`checkpoint_fs::process::die_without_core`, so no core dump starts a crash
reporter). It adds no new package. `checkpoint-fs` stays unsafe-free on Unix.

**`nix`** is maintained by [nix-rust](https://github.com/nix-rust/nix).
The macOS-only `user` feature exposes the safe `User::from_uid` wrapper.
The wrapper owns the unsafe `getpwuid_r` call and its buffers. The package
uses `libc` for FFI. `nix` and the new build dependency `cfg_aliases` are MIT.
The already locked `bitflags`, `cfg-if` and `libc` are MIT OR Apache-2.0.
[RUSTSEC-2021-0119](https://rustsec.org/advisories/RUSTSEC-2021-0119.html)
concerns `getgrouplist` and is fixed in the selected version. The removal
boundary is `checkpoint-fs/src/account.rs::home_from_directory_service`,
its CLI caller, and the macOS dependency declaration.

**`unicode-normalization`** 0.1.26 is maintained by
[unicode-rs](https://github.com/unicode-rs/unicode-normalization). The license
is (MIT OR Apache-2.0) AND Unicode-3.0. Its sole locked dependency is `tinyvec`
1.13.3 (Zlib OR Apache-2.0 OR MIT), which forbids unsafe code. The normalization
crate has internal unchecked character conversions in its Hangul algorithms.
The policy uses its safe decomposition API for Unicode component keys.
Neither package had an entry in RustSec when assessed. The pure planner can
compare APFS names on any host. Live restore selects the policy on macOS.
Remove the APFS policy in `checkpoint-fs/src/apfs.rs`, its callers and tests,
and the dependency entry to drop it.

**`cap-std`** was evaluated as the Linux containment backend and rejected for
production. It is a sound containment engine, but it adds four transitive crates
and tens of thousands of lines of sandbox emulation to reach guarantees that
about 150 lines of dependency-free std code reproduce, and its public API makes
two requirements impossible without working around it: terminal no-follow and
directory fsync. Measurements and the comparison tests are in
`checkpoint-fs/tests/cap_eval.rs`.

### Test-only dependencies

| Crate | Where | Why |
|---|---|---|
| `serde_json` 1 (features `std`, `unbounded_depth`) and `serde` 1 | `checkpoint-format` dev-dependencies, `tests/parser_comparison/` | A second JSON parser for the parser comparison harness (below). `serde` appears only to name the `Deserialize` trait. Nothing in `src/` uses either. |

**Parser decision.** The production parser is hand-written (`checkpoint-format/src/parse.rs`)
and `serde_json` was evaluated as a replacement. Both were run over the same
corpora (45 oracle cases, 118 golden-store files, 141 generated hostile inputs)
and accepted and refused identically, with the same typed codes. The hand-written
parser stays because it needs no dependency, owns the depth law (an explicit heap
stack, so deep input refuses instead of overflowing; `serde_json`'s recursion
limit is fixed at compile time and can only be disabled), produces diagnosable
typed failures with path details, and uses less peak memory on the shapes that
matter (large objects and arrays). The comparison stays reproducible as tests:
`checkpoint-format/tests/parser_comparison/main.rs` (`agree_on_node_oracle_battery`,
`agree_on_lane_c_fixtures`, `agree_on_hostile_corpus`,
`fixture_records_verify_identically_under_both`, and the `blocker_*` tests for
lone surrogates, depth and invalid UTF-8).

## Candidates (not approved; evaluated at addition)

- Typed API structures: `serde`, `serde_json`, `thiserror`.
- A narrowly configured time implementation for exact UTC millisecond timestamps.
- `tempfile` as a runtime dependency for proof scratch directories.
- `clap` or a smaller typed CLI parser, judged against the existing grammar
  (the current parser is hand-written and tested to the byte).
- Testing and supply chain: `proptest`, `cargo-fuzz`, `assert_cmd`, `loom`
  (in-memory concurrency only, never filesystem crash proof), `cargo-mutants`,
  `cargo-deny`, `cargo-audit`, `cargo-vet`.

## Not without measurement or a clear need

An async runtime, a database, networking, a GUI framework, a plugin framework, a
logging or telemetry stack, ubiquitous data-parallel libraries, compression
(a codec byte is reserved in the pack format), and **any serializer that is
allowed to choose hash-authoritative bytes implicitly**.

## Standing rules

- **Canonical serialisation is never delegated.** The canonical writer in
  `checkpoint-format` is the only producer of identity-participating bytes,
  whatever parser feeds it. A change here is a format change
  ([`STORE-FORMAT.md`](STORE-FORMAT.md) §4).
- **Unsafe is accounted for.** Workspace crates are `#![forbid(unsafe_code)]`
  except `checkpoint-fs`, which is `deny` with one scoped exception
  ([`FS-THREAT-MODEL.md`](FS-THREAT-MODEL.md) §6). Unsafe in a third-party
  dependency is recorded in that dependency's note above.
- **A new parser must accept every valid store.** The lone-surrogate, depth and
  invalid-UTF-8 behaviours are blockers with required fixtures, not assumptions
  (`STORE-FORMAT.md` §8).
