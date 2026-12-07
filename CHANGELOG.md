# Changelog

All notable changes to **Wilis** are documented in this file.

## [0.7.1] - 2026-12-07

### Comprehensive Security Audit Remediation & Polyglot Binding Hardening (21 Findings Resolved)
Preserves **zero external Rust dependencies** (`[dependencies]` empty), **zero external dependencies across all 16 language bindings**, and **100% compatibility with all locked Known-Answer Test Vectors** (`WilisPerm-384`, `WilisHash-256`, `WilisXOF`, `WilisMAC`, `WilisAEAD`, `WilisKDF` v2/v3, `WilisKEM`, `WilisSign`, `WILS` v1/v2, `WPKE` v1/v2, `WDIR` v1/v2, `WRAT` v1, `WRST` v1).

- **Stateless `WilisSLH` Upgraded to Full 64-Bit Hypertree (`sign/stateless.rs`, `kem/signcrypt.rs`)**:
  - Replaced the 8-bit (`256`-instance) hypertree and 32-bit address truncation with a NIST FIPS 205-class 64-bit hypertree (`HT_LAYERS = 16`, `SUBTREE_HEIGHT = 4`, `H = 64` -> $2^{64}$ FORS instances; `FORS_TREES = 16`, `FORS_HEIGHT = 8`), collision-free 64-bit subtree addressing, and `SLH_SIG_BYTES = 40_997` (`WILIS_SIGNCRYPT_OVERHEAD = 42_726`) while keeping `SLH_PK_BYTES = 100` and `SLH_SK_BYTES = 164` unchanged.
- **Eliminated `WilisPAKE` Offline Dictionary & Server Password Oracle (`protocols/pake.rs`, `net/channel.rs`)**:
  - Replaced plaintext `WKP1` header XOR masking with headerless rejection-sampled uniform `u32` smearing (`PAKE_MASKED_PK_BYTES = 3_104`) and infallible branchless division-free Barrett unmasking (`ct_mod_q_u32`), removing both the passive offline distinguisher and the server-side `Err` password oracle.
- **Pre-Transmission Stateful Signing Key Persistence in `WilisNet` (`net/channel.rs`, `net/mod.rs`, `cli/extra_cmd.rs`)**:
  - Added `PqTcpChannel::connect_with_key_persist` and `send_file_over_tcp_persisted` so stateful WOTS+ leaf advancement is durably persisted BEFORE handshake bytes hit the TCP socket, preventing catastrophic WOTS+ one-time key reuse on crash or abort.
- **Malicious-Dealer Proof in `WilisVSS` & Threshold Enforcement (`protocols/vss.rs`)**:
  - Added a 16-round Fiat-Shamir non-interactive degree-$\le(K-1)$ polynomial consistency proof over $\mathrm{GF}(2^8)$ verified inside `vss_verify_share` (soundness $> 1 - 2^{-127.9}$, information-theoretically hiding $P(0)$) and enforced `shares.len() >= threshold` in `vss_combine`.
- **Resilient `PqRatchetSession` Messaging & Persistent KDF Preservation (`ratchet/pq_session.rs`, `ratchet/persist.rs`, `ratchet/mod.rs`, `cli/extra_cmd.rs`)**:
  - Added a bounded previous-epoch (`epoch - 1`) receive window and deterministic simultaneous-rekey glare resolution (`WPQS` v1/v2 backward-compatible state encoding), added `open_pq_session_with_params`/`load_pq_session_with_params` so `High`/`Paranoid` KDF tiers are never silently downgraded, and wrote CLI outputs BEFORE committing updated ratchet state.
- **Archive, Protocol, Stego, Audit & Core Utility Fixes (`archive/stream_dir.rs`, `protocols/totp.rs`, `utils/stego.rs`, `utils/memlock.rs`, `audit/avalanche.rs`, `vault/deniable.rs`, `hash/tree_hash.rs`, `core/simd.rs`)**:
  - Fixed `WDIR` v2 staging path collision (e.g., `backup.d`), banned `/tmp` fallback, shredded temporary staging files, and added read-only dry-run validation + rollback cleanup on `decrypt_directory_v2_*`.
  - Fixed RFC 4226 §5.4 `0x0F` dynamic truncation mask in `WilisTOTP` and hardened RFC 4648 `decode_base32` against mid-string `=`, invalid quantum lengths, and non-zero pad bits.
  - Hardened `WilisStego` BMP header parsing (strict DIB checks, active pixel scanline layout skipping 4-byte row padding) and replaced dense `O(N)` permutation allocation with `O(needed_bits)` sparse Fisher-Yates.
  - Fixed 32-bit Linux `struct rlimit` ABI (`c_ulong`), upgraded `audit/avalanche.rs` to multi-state SAC and full Webster-Tavares $6 \times \binom{384}{2}$ BIC, added deterministic passphrase-derived jittered hidden volume offsets in `vault/deniable.rs`, and wired production 4-way SIMD (`permute_4x` with `not(miri)` guards) into `hash/tree_hash.rs`.
- **C-ABI v0.7.1 (33 → 35 Exports), CLI Hardening & All 16 Language Bindings (`ffi/c_api.rs`, `include/`, `cli/`, `main.rs`, `bindings/`)**:
  - Added `wilis_siv_seal_nonce` and `wilis_siv_open_nonce`, non-consuming size queries in `wilis_sign_message`, `O(1)` size queries in `wilis_signcrypt`, and exported `WILIS_KDF_INTERACTIVE_BLOCKS`/`WILIS_SIGN_DEFAULT_HEIGHT`.
  - Hardened CLI keygen overwrite guards, same-file checks, `64 MiB` WILS/WPKE/WSIG v1 read bounds, `--pass-prompt` for `hidden`/`send`/`recv`, strict subcommand flag validation, `ZeroizeStr` RAII fields on `Command`, and `argv` zeroization in `main.rs`.
  - Fixed all 16 bindings: Bun/Deno fixed-length & empty-buffer pointer safety, Kotlin JVM default-package compilation + self-test, unified `349,520`-block KDF & `height=6` defaults, strict `6..=8` TOTP digits & null/bounds checks, LuaJIT `zeroize` cdata enforcement, Java 32/64-bit `SIZE_T` adaptation + native buffer zeroization (Java, Dart, PHP, Ruby, LuaJIT, Zig), Node.js ESM validation + expanded error-checked N-API addon, and hardened CI/Release dependency & version-tag checks (`tests/v071_audit_regressions.rs`).

## [0.7.0] - 2026-11-25

### Polyglot SDK Release — 33-Function C-ABI & 16 Zero-Dependency Language Bindings
Preserves **zero external Rust dependencies** (`[dependencies]` empty), **zero external dependencies across all 16 language bindings**, and **100% backward ABI/wire compatibility** with all prior `v0.4.x`–`v0.6.0` releases.

- **Expanded `libwilis` C99 ABI (`ffi/c_api.rs`, `include/wilis.h`) — 21 → 33 Exported Functions**:
  - Added `WILIS_ERR_BUF_TOO_SMALL = -4`, `WILIS_SIGNCRYPT_OVERHEAD = 9894`, strict two-call variable-length output sizing, overlap/null guards, and error-path output wiping.
  - Exported 12 new functions: `wilis_ct_eq`, `wilis_zeroize`, `wilis_kdf_parallel_derive`, `wilis_signcrypt`, `wilis_unsigncrypt`, `wilis_totp_at`, `wilis_fpe_encrypt`, `wilis_fpe_decrypt`, `wilis_mnemonic_encode`, `wilis_mnemonic_decode`, `wilis_lz_compress`, `wilis_lz_decompress`.
- **16 Zero-Dependency Language & Runtime Bindings (`include/wilis.hpp`, `bindings/`)**:
  - **C99** (`include/wilis.h`) & **C++17 Header-Only RAII** (`include/wilis.hpp` with auto-zeroizing `SecretArray<N>`).
  - **Python 3** (`bindings/python/wilis_py.py`, stdlib `ctypes` — upgraded to 33/33 functions).
  - **Go** (`bindings/go/wilis.go`, `go.mod`, `wilis_test.go`, native `cgo` — upgraded to 33/33 functions).
  - **Node.js / TypeScript** (`bindings/node/wilis.mjs`, `wilis.d.ts`, `test.mjs`, plus native N-API C addon `wilis_napi.c` & `binding.gyp`).
  - **Deno** (`bindings/deno/wilis.ts`, built-in `Deno.dlopen` — 33/33) & **Bun** (`bindings/bun/wilis.ts`, built-in `bun:ffi` — 33/33).
  - **C# / .NET 8+** (`bindings/csharp/Wilis.cs`, `Wilis.csproj`, P/Invoke + `WilisSecret` `IDisposable` — 33/33).
  - **Java 22+ Project Panama FFM** (`bindings/java/Wilis.java`, `java.lang.foreign` — 33/33) & **Kotlin JVM** (`bindings/kotlin/Wilis.kt` — 33/33).
  - **Zig 0.13+** (`bindings/zig/wilis.zig`, native `extern "c"` — 33/33) & **Swift** (`bindings/swift/Wilis.swift`, `module.modulemap` — 33/33).
  - **Ruby 3+** (`bindings/ruby/wilis.rb`, stdlib `Fiddle` — 33/33), **PHP 8+** (`bindings/php/Wilis.php`, built-in `FFI` — 33/33), **LuaJIT** (`bindings/lua/wilis.lua`, `ffi.cdef` — 33/33), and **Dart 3+** (`bindings/dart/wilis.dart`, `dart:ffi` — 33/33).
  - Unified matrix & quickstart reference in [`bindings/README.md`](bindings/README.md).
- **Multi-Language CI, Release Packaging & Test Suite (`tests/v070_ffi_bindings.rs`, `.github/workflows/`)**:
  - Added `tests/v070_ffi_bindings.rs` verifying all 12 new C-ABI exports, two-call sizing, error wiping, null/overlap rejection, and LZ bomb guards (**64 / 64 passing tests**).
  - Expanded GitHub Actions CI to live-test **C99**, **C++17**, **Python 3**, **Go**, **Node.js**, **Ruby**, and **PHP** against compiled `libwilis`, and updated `release.yml` to ship all 16 bindings in every Linux, macOS, and Windows archive.

## [0.6.0] - 2026-11-25

### Major Platform Release — NTT/SIMD Acceleration, SIV, TreeHash, Parallel KDF, Stateless `WilisSLH`, Signcryption, 6 Crypto Protocols, `WilisNet` PQ TCP, Seekable/Streaming v2 Containers, OS Hardening, Multi-Language Bindings & 8-Part Audit
Preserves **zero external Rust dependencies** (`[dependencies]` empty) and 100% wire compatibility with all `v0.4.x`–`v0.5.0` containers, keys, signatures, and locked KAT vectors.

- **Cryptographic Core & Performance (`kem/ntt.rs`, `core/simd.rs`, `aead/siv.rs`, `hash/tree_hash.rs`, `kdf/parallel_kdf.rs`)**:
  - Constant-time `O(N log N)` twisted Cooley-Tukey **NTT mod `q = 7681`** with branchless Barrett reduction integrated into `WilisKEM` (`Poly::mul`), bit-exact with schoolbook multiplication.
  - Runtime-dispatched hardware **4-way AVX2 (x86_64) & 2-way NEON (AArch64) SIMD** `permute_4x` with bit-exact scalar fallback.
  - Nonce-Misuse-Resistant **`WilisAEAD-SIV`** (`siv_seal`/`siv_open`, 64-byte synthetic tag).
  - Multi-core **`WilisTreeHash`** parallel Merkle hash + `O(log N)` chunk inclusion proofs (`TreeProof`).
  - Multi-lane parallel **`WilisKDF` v3** (`1..=16` lanes with deterministic cross-lane folding barriers & full scratchpad zeroization).
- **Post-Quantum Signatures, Signcryption & 6 Cryptographic Protocols (`sign/stateless.rs`, `kem/signcrypt.rs`, `protocols/`)**:
  - Stateless unlimited-use **`WilisSLH`** (FORS + 2-layer WOTS+ Hypertree; `WLP1`/`WLS1`/`WLSG` + CLI `slh-keygen`/`slh-sign`/`slh-verify`).
  - Unified PQ Signcryption **`WPSC` v1** (`WilisKEM` + `WilisSLH` + `WilisAEAD`, anti-surreptitious-forwarding).
  - **`WilisTOTP`** (RFC 4226/6238 on `WilisMAC-256` + RFC 4648 Base32), **`WilisFPE`** (unbiased 10-round Feistel over radix `2..=256`), **`WilisVSS`** (blinded Merkle shares + $g(0)=0$ proactive share refresh), **`WilisZKP`** (`WZKP` v1 single-use 64-round hash Sigma proof), **`WilisTimeLock`** (`WTLK` v1 sequential delay puzzle), and **`WilisPAKE`** (password-masked `WilisKEM` mutual key exchange).
- **Storage, Containers, Hardening & Privacy (`utils/`, `stream/seekable.rs`, `archive/stream_dir.rs`, `vault/`)**:
  - OS memory hardening (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, `mlock`/`VirtualLock` `LockedBuf`) and anti-TOCTOU multi-pass **`wilis shred`**.
  - Pure-Rust lossless **`WilisLZ` (`WLZ1`)** compression with decompression-bomb ceiling protection.
  - Random-access `O(1)` seekable encrypted container **`WSEK` v1** (`SeekableReader::read_at`).
  - True constant-memory streaming **`WDIR` v2** directory archiver preserving empty directories, Unix executable bits, and optional per-file `WilisLZ` compression.
  - UNIX stdin/stdout pipe (`--in -` / `--out -`) support across `encrypt-file`, `decrypt-file`, `hash`, and `mac`.
  - **256-word phonetic mnemonic backup** (`wilis mnemonic`), **`WENC` v1 passphrase-protected secret keys** (`key-protect`/`key-unlock`), **`WKRN` v1 trusted keyring** with expiration & revocation (`keyring`), **Plausible Deniability Dual-Passphrase Hidden Volumes** (`wilis hidden`, single-KDF constant-effort unlock), and **Keyed-Scatter LSB Steganography** for 24/32-bit BMP & 16-bit PCM WAV (`wilis stego`).
- **Networking, Persistent Ratchet, Vault Upgrades & DevEx (`net/channel.rs`, `ratchet/persist.rs`, `vault/store.rs`, `cli/`)**:
  - **`WilisNet` (`wilis send` / `wilis recv`)**: Pure-`std::net` post-quantum encrypted framed TCP file transfer supporting both PKI (`WHSH`) and zero-PKI `WilisPAKE` modes with automatic `WPRK` PCS rekeying.
  - **Persistent Encrypted PQ Ratchet (`WRST` v1 / `wilis ratchet`)** (`init`, `accept`, `encrypt`, `decrypt`, `rekey`, `apply-rekey`).
  - **`WilisVault` upgrades**: `vault rekey`, `vault search`, `vault totp` (raw Base32 & `otpauth://`), `vault export` / `import --merge` (ASCII-armored `WILIS VAULT`).
  - **`wilis inspect`**, **`wilis passgen`** (unbiased passwords & passphrases), and **`wilis completions`** (`bash`, `zsh`, `fish`, `powershell`).
- **Expanded FFI, Multi-Language Bindings, 8-Part Audit & CI Miri (`ffi/`, `include/wilis.h`, `bindings/`, `audit/timing.rs`, `.github/workflows/ci.yml`)**:
  - Exported `wilis_siv_seal`, `wilis_siv_open`, `wilis_tree_hash_256`, `wilis_slh_keygen`, `wilis_slh_sign`, `wilis_slh_verify` across C99 & Python 3, plus new **Go (`bindings/go/wilis.go`)** and **Node.js/TypeScript (`bindings/node/wilis.mjs` + `.d.ts`)** bindings.
  - Upgraded `wilis audit` to **8 parts** adding empirical `dudect`-style Welch's t-test timing verification + NTT/SIMD/SIV/SLH engine verification, added a dedicated **Miri UB CI job**, and completed a full pre-release security self-audit pass across all new code + 39-parser adversarial fuzzing.

## [0.5.0] - 2026-11-25

### Major Feature Release — Multi-Recipient Streaming PQ Encryption, PQ-PCS Ratchet, Length-Hiding Padding, Streaming Sign, ASCII Armor & Expanded FFI
100% wire-compatible with all `v0.4.x` containers, keys, signatures, and locked Known-Answer Test Vectors, while preserving **zero external Rust dependencies**.

- **Multi-Recipient Streaming Post-Quantum Encryption (`WPKE` v2 — `kem/multi.rs`, `cli/kem_cmd.rs`)**: Encrypts arbitrarily large multi-GB files in constant memory (`O(chunk_size)` RAM) for **1 to 64 post-quantum recipients** simultaneously (`--pk alice.wkp --pk bob.wkp ...`). Uses anonymous recipient slots (no plaintext key fingerprints), constant-slot decapsulation (no slot-index timing leak), full header-digest AAD binding across every chunk, and automatic backward-compatible `WPKE` v1/v2 detection in `pub-decrypt`.
- **Post-Quantum Authenticated Handshake & Post-Compromise-Secure Ratchet (`ratchet/pq_session.rs`)**: Added `PqRatchetSession` with mutually authenticated `WilisKEM` + `WilisSign` handshakes (`WHSH` v1), epoch-bound messages (`WRP2` v1), and transactional MAC-authenticated post-quantum KEM rekey packets (`WPRK` v1) delivering full **Post-Compromise Security (break-in recovery)** even after full prior session state compromise.
- **Canonical Length-Hiding Padding (`WilisPad` — `utils/padding.rs`, CLI `--pad` / `--unpad`)**: Mitigates traffic-analysis and plaintext-length side channels by framing plaintexts to exact multiples of `16..=65536` bytes with constant-time sentinel & zero-byte verification.
- **PEM-Style ASCII Armor (`WilisArmor` — `utils/armor.rs`, CLI `--armor`)**: Added 64-char wrapped canonical Base64 armor blocks (`WILIS MESSAGE`, `WILIS ENCRYPTED`, `WILIS SIGNATURE`, `WILIS PUBLIC KEY`) protected by a constant-time verified 24-bit `WilisHash-256` integrity checksum, with seamless auto-detection on `decrypt-text`, `pub-decrypt`, and `verify`.
- **Constant-Memory Multi-GB Streaming Digital Signatures (`WSIG` v2 — `sign/keypair.rs`, `cli/sign_cmd.rs`)**: Added `SigningKey::sign_stream` and `VerifyingKey::verify_stream` streaming files in 64 KiB constant RAM with strict domain separation (`WSIG_MG2` vs `WSIG_MG1`), while keeping full backward compatibility with `WSIG` v1 signatures.
- **Expanded C99 ABI & Python 3 Binding (`ffi/c_api.rs`, `include/wilis.h`, `bindings/python/wilis_py.py`)**: Exported `wilis_version`, `wilis_subkey_derive`, `wilis_sign_keygen`, `wilis_sign_message` (atomic stateful `sk_inout` update), and `wilis_verify_message` with `ffi_guard`, overlap checks, and secret zeroization.
- **7-Part Scientific Cryptanalysis Audit & Expanded Fuzz/Integration Suite (`audit/`, `tests/v050_features.rs`, `tests/bug_audit_fuzz.rs`)**: Upgraded `wilis audit` to 7 parts (verifying `WPKE` v2 multi-recipient isolation, PQ-PCS ratchet healing, and `WilisPad` tamper rejection), expanded parser fuzzing to all 22 binary/text parsers, and reached **48 / 48 passing tests** under `RUSTFLAGS="-D warnings"`.

## [0.4.7] - 2026-11-25

### Bug Fixes & Deep Security Audit (Round 7)
- **Eliminated C-FFI Aliasing UB on KEM Error Paths (`ffi/c_api.rs`)**: Scoped immutable input slice borrows (`pk`, `sk`, `ct`) inside blocks that strictly end before any mutable output buffer (`ct_out`, `ss_32_out`) is zeroized or written in `wilis_kem_encapsulate` and `wilis_kem_decapsulate`, preventing Stacked/Tree Borrows aliasing UB under in-place error calls.
- **Fixed Silent KDF Strength Downgrade in `WilisVault` CLI (`vault/store.rs`, `cli/vault_cmd.rs`, `cli/args.rs`, `cli/mod.rs`)**: Added `Vault::load_encrypted_with_params` and tracked explicit `--strength` overrides so `vault set` and `vault del` preserve the vault's original `KdfParams` (preventing silent downgrade of `high`/`paranoid` vaults back to `interactive`); rejected duplicate secret keys in `Vault::from_bytes`.
- **Eliminated Debug/Release Divergence in `GF(2^8)` & `Poly::pack` (`split/gf256.rs`, `split/shamir.rs`, `kem/poly.rs`)**: Added panic-free `gf_checked_div(a, b) -> Option<u8>` (used in `combine_shares`), upgraded `gf_div(a, 0)` and `Poly::pack` (`coeff >= Q`) from `debug_assert!` to consistent `assert!` so release builds never silently return `0` or corrupt adjacent packed 13-bit coefficients; wrapped `Poly::from_msg_bits` mask in `core::hint::black_box`.
- **Atomic Symlink-Safe `WilisDir` Extraction & `EINTR` Retry (`archive/unpack.rs`)**: Switched `unpack_directory` file extraction to CSPRNG-named `O_EXCL` sibling temp files (`mode 0600`) + `sync_all()` + re-verified symlink check + atomic `fs::rename`, closing the open/truncate symlink TOCTOU window and preventing partial files on mid-stream failure; added `EINTR` retry on trailing-byte check.
- **Accurate Streaming OS I/O Error Propagation (`stream/decrypt_stream.rs`)**: Distinguished `io::ErrorKind::UnexpectedEof` (`AuthenticationFailed`) from genuine OS/disk errors (`WilisError::Io`) when reading chunk ciphertexts and tags.
- **Secret `Debug` Redaction, Keygen Atomicity, Leaf-Burn & Device-Hang Protection (`cli/args.rs`, `cli/file_cmd.rs`, `cli/kem_cmd.rs`, `cli/sign_cmd.rs`, `utils/prompt.rs`, `mac/`, `xof/`, `hash/`, `bindings/python/wilis_py.py`)**: Implemented redacted `fmt::Debug` for `AuthInput`, `VaultAction`, and `Command`; wrote `.wks` before `.wkp` in `kem-keygen` with cleanup on partial failure (preventing orphaned public keys); rejected existing directory `--out` up front across `encrypt-file`/`decrypt-file`/`pub-encrypt`/`pub-decrypt`/`sign` (preventing `sign` from burning a one-time WOTS+ leaf on an invalid output dir); rejected non-regular files (such as `/dev/zero`, pipes, directories) in `hash_keyfile`; checked Windows `INVALID_HANDLE_VALUE` in `EchoGuard`; eliminated unwiped 16-byte stack block copies in `WilisMac`/`WilisXof`/`WilisHash`; hardened Python `mac_verify` key-length check & KEM corruption self-test; added `regression_v047_audit_fixes_verified` (**42 / 42 tests**).

## [0.4.6] - 2026-11-25

### Bug Fixes & Deep Red-Team Security Audit (Round 6)
- **Full Mathematical LWE Secret-Key Verification (`kem/mlwe.rs`)**: Added Module-LWE consistency verification in `KemSecretKey::from_bytes` checking both `s` and recovered noise `e = t - A*s` strictly lie in `CBD_2` range (`{-2..=2} mod 7681`), catching any single-bit corruption in `s`, `rho`, or `t` with probability `1 - 2^-8130` while remaining 100% compatible with existing `WKS1` keys.
- **Pack-Time Consistency, Anti-TOCTOU & All-or-Nothing Dry-Run Validation in `WilisDir` (`archive/pack.rs`, `archive/unpack.rs`, `cli/dir_cmd.rs`)**: Rejected non-UTF-8 filenames (replacing lossy substitution), rejected case-folding duplicates & unsafe paths at pack time so `encrypt-dir` can never emit an un-extractable backup, added Unix `(dev, ino)` anti-TOCTOU symlink verification + concurrent file-growth detection, added full read-only `validate_wdir_buffer` dry-run before touching disk during `decrypt_directory_*`, cleaned up partial files on mid-stream error, and rejected non-directory `--out` paths before running KDF.
- **OOM-Safe Bounded Key/Signature/Vault Reading (`utils/zeroize.rs`, `cli/kem_cmd.rs`, `cli/sign_cmd.rs`, `vault/store.rs`, `cli/vault_cmd.rs`)**: Added `read_bounded_file(path, max_bytes)` so passing `/dev/zero` or multi-GB accidental files to `--pk`, `--sk`, `--sig`, or vault loads fails immediately without OOM; caught dangling symlinks in `vault init`.
- **Defensive C-FFI Error Output Zeroization (`ffi/c_api.rs`)**: Zeroized `key_32_out` / `pk_out` / `sk_out` / `ct_out` / `ss_32_out` on error paths in `wilis_kdf_derive`, `wilis_kem_keygen`, `wilis_kem_encapsulate`, and `wilis_kem_decapsulate`.
- **Eliminated `$PATH` Hijacking in Hidden Passphrase Prompt (`utils/prompt.rs`)**: Resolved `stty` exclusively from absolute system paths (`/bin/stty`, `/usr/bin/stty`) and silenced non-TTY stderr noise.
- **Constant-Time Compiler Barriers & Regression Suite (`kem/poly.rs`, `split/gf256.rs`, `tests/known_answer_vectors.rs`)**: Wrapped branchless constant-time masks in `core::hint::black_box` and added `regression_v046_audit_fixes_verified` (**41 / 41 tests**).

## [0.4.5] - 2026-11-24

### Bug Fixes & Deep Protocol / Filesystem / CLI Hardening (Round 5)
- **Canonical `WILS` v2 Stream Framing (`stream/decrypt_stream.rs`)**: Enforced `ct_len == chunk_size` on all non-final chunks (`is_final == false`), blocking non-canonical chunk boundaries and zero-byte non-final chunk CPU DoS attacks.
- **Case-Insensitive Collision, File-vs-Dir & Permission Hardening in `WilisDir` (`archive/unpack.rs`, `archive/pack.rs`)**: Rejected case-folding duplicate paths (`Secret.txt` vs `secret.txt` on macOS APFS / Windows NTFS) and file-vs-directory prefix conflicts (`a/b` vs `a/b/c.txt`); enforced owner-only `0600` file / `0700` directory Unix modes + `sync_all()` on extraction; rejected existing directory paths as archive output targets up front.
- **`WilisSign` Merkle Root Consistency Verification (`sign/keypair.rs`)**: Verified `root == build_merkle_tree(secret_seed, pub_seed, height)` in constant time inside `SigningKey::from_bytes`, preventing faulted/corrupted `WSK1` secret keys from burning one-time WOTS+ leaves on unverifiable signatures.
- **Terminal Escape Injection & Bounds Hardening in `WilisVault` (`vault/store.rs`)**: Rejected control characters (newlines, NUL, ANSI escapes) in vault secret names across `Vault::set` and `Vault::from_bytes` (preventing terminal spoofing in `vault list`) and enforced explicit key/value length caps.
- **Key-Clobber Prevention, Duplicate-Flag Rejection & `split-key` Secret Zeroization (`cli/args.rs`, `cli/kem_cmd.rs`, `cli/sign_cmd.rs`)**: Blocked overwriting `.wkp`/`.wks` keys in `pub-encrypt`/`pub-decrypt`, blocked overwriting 2FA `--keyfile` via `--out`/`--file`, rejected empty/directory `--out` prefixes in `kem-keygen`/`sign-keygen`, rejected duplicate single-value CLI flags across all commands (preventing flag-shadowing injection), and wrapped `--secret` in `ZeroizeStr` in `parse_split_key`.
- **32-Bit AAD Capacity Overflow Guards & Regression Suite (`stream/chunk_nonce.rs`, `format/container.rs`, `kem/hybrid.rs`, `ratchet/session.rs`, `tests/known_answer_vectors.rs`)**: Used `saturating_add` in AAD capacity calculations and added `regression_v045_audit_fixes_verified` (**40 / 40 tests**).

## [0.4.4] - 2026-11-24

### Bug Fixes & Atomic File-Security Hardening (Round 4)
- **Eliminated Predictable `.tmp` Symlink Attacks & Concurrent Collisions (`utils/zeroize.rs`, `vault/store.rs`, `cli/file_cmd.rs`, `cli/kem_cmd.rs`, `cli/sign_cmd.rs`, `archive/pack.rs`)**: Replaced fixed `.tmp`/`.wilis.tmp` filenames with `create_unique_temp_file` and `write_atomic_file` using CSPRNG 16-hex suffixes + `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL` on Unix, `CREATE_NEW` on Windows) so temp files never follow pre-existing symlinks and never collide across concurrent invocations; added `sync_all()` crash durability before `fs::rename`, enforced Unix `0600` permissions on decrypted outputs (`decrypt-file`, `pub-decrypt`) from birth, and refused writing sensitive files onto existing symlinks.
- **Hard-Link Detection for In-Place Safety (`utils/zeroize.rs`)**: Extended `paths_refer_to_same_file` on Unix to compare `(dev, ino)` metadata so hard links pointing to the same file are also caught as `--in == --out`.
- **Audit Edge-Case & Benchmark Fixes (`audit/key_sensitivity.rs`, `audit/randomness.rs`, `cli/bench_cmd.rs`)**: Fixed `analyze_kem_cca2(0)` vacuously reporting `passed: true`; guarded `runs_denom <= 0.0` against `0.0 / 0.0 = NaN` in `analyze_keystream_randomness`; replaced `assert_eq!` panic in `wilis bench` with full plaintext equality check returning `Err` plus `elapsed.max(1e-9)` div-by-zero guard.
- **Accurate OS I/O Error Propagation (`cli/file_cmd.rs`, `format/header.rs`, `archive/unpack.rs`)**: Distinguished `io::ErrorKind::UnexpectedEof` (truncated format) from real OS errors (such as `EISDIR` when passing a directory path) so filesystem errors are never disguised as truncation errors.
- **Error-Path Hex & CLI Memory Zeroization (`utils/hex.rs`, `cli/mod.rs`)**: Zeroized partially decoded secret bytes on `decode_hex` failure and wiped CLI `plaintext`, `secret_hex`, and `shares` buffers immediately after command execution.
- **Regression Suite (`tests/known_answer_vectors.rs`)**: Added `regression_v044_audit_fixes_verified` (**39 / 39 tests**).

## [0.4.3] - 2026-11-23

### Bug Fixes, Python FFI Hardening & Locked Known-Answer Test Vectors (Round 3)
- **WOTS+ Step Overflow Guard (`sign/wots.rs`)**: Prevented silent `u8` addition wrap-around in `wots_chain` by computing bounds in `u16` and asserting `start_step + steps <= WOTS_MAX_STEP` (`15`).
- **Python Binding Hardening (`bindings/python/wilis_py.py`)**: Added strict `0..=0xFFFF_FFFF` `u32` bounds checks in `kdf_derive` (preventing silent `ctypes.c_uint32` wrap-around that could weaken KDF work factors on out-of-range ints), added `try ... finally: ctypes.memset(...)` zeroization for all temporary ctypes secret buffers (`key`, `passphrase`, `sk`, `pt`, `ss`), added constant-time `mac_verify` (`hmac.compare_digest`), and expanded `__main__` self-tests.
- **Panic-Free `ContainerHeader::to_bytes` (`format/header.rs`)**: Replaced `.expect(...)` when `version == FORMAT_VERSION_V2` and `chunk_size == None` with safe `DEFAULT_CHUNK_SIZE` fallback.
- **RAII Secret Zeroization & Buffer Wiping (`cli/args.rs`, `cli/split_cmd.rs`, `utils/base64.rs`, `aead/absorb.rs`)**: Replaced manual passphrase/vault-value cleanup with an RAII `ZeroizeStr` wrapper so even `?` early returns wipe parsed CLI secrets; zeroized Base64 decode scratch & partial output buffers on error, `split-key`/`combine-key` formatted secret strings, and `absorb_aad` padded block.
- **Locked Known-Answer Test Vectors (`tests/known_answer_vectors.rs`)**: Verified all 32 `ROUND_CONSTANTS` mathematically match `floor(2^64 * frac(p_i^(1/5)))` (32/32 exact) and locked permanent golden KAT vectors for `WilisPerm-384`, `WilisHash-256`, `WilisXOF`, `WilisMAC`/`derive_subkey`, `WilisAEAD`, `WilisKDF` v2 (with & without 2FA keyfile), `WilisKEM`, `WilisSign`, and `WilisRatchet` (**38 / 38 tests**).

## [0.4.2] - 2026-11-23

### Bug Fixes & Deep Audit Pass (Round 2)
- **Constant-Time Post-Quantum KEM Arithmetic (`kem/poly.rs`, `kem/mlwe.rs`)**: Eliminated variable-time hardware integer division (`rem_euclid`, `%`) and secret-dependent branches across `Poly::add`, `Poly::sub`, `Poly::mul` (replaced with exact branchless Barrett reduction mod `q = 7681`), `Poly::to_msg_bits`, and `Poly::sample_cbd2`; zeroized `Poly::mul` stack accumulator, `vec_dot` intermediates, partial secret polynomials on `KemSecretKey::from_bytes` errors, and stack RNG seeds on failure; wrapped FO implicit-rejection select mask in `core::hint::black_box`.
- **C-FFI Panic Safety, UB & Buffer Aliasing Protection (`ffi/c_api.rs`)**: Wrapped all 10 `extern "C"` exports in `std::panic::catch_unwind` (preventing panics from unwinding across the C-ABI boundary); rejected lengths `> isize::MAX` before `slice::from_raw_parts(_mut)`; ended input slice borrows before writing outputs so in-place AEAD/hash/MAC/XOF calls are alias-safe; rejected overlapping output buffers in `wilis_kem_keygen`, `wilis_kem_encapsulate`, and `wilis_aead_seal`.
- **Archive Symlink-Escape, Cross-Platform Path & 32-Bit Loop Fixes (`archive/unpack.rs`, `archive/pack.rs`)**: Blocked writing through pre-existing symlinks in extraction directories (`symlink_metadata` check across every path prefix & target); blocked colons/ADS, control chars, trailing dots/spaces, Windows reserved device names (`CON`/`NUL`/`COM1`–`9`/`LPT1`–`9`), and duplicate entry paths; fixed 32-bit `remaining as usize` truncation infinite loop in both `pack_directory` and `unpack_directory`; zeroized `unpack_directory`'s 64 KiB plaintext copy buffer even on error.
- **32-Bit / 64-Bit Cross-Platform KDF Determinism (`kdf/memory_kdf.rs`, `kdf/params.rs`)**: Computed Pass 0 and Pass `1..T` scratchpad index modulo in `u64` before casting to `usize` so `WilisKDF` produces identical keys on both 32-bit and 64-bit targets (100% bit-identical to existing 64-bit keys); used `saturating_mul` in `KdfParams::memory_bytes`.
- **Unix `EINTR` Resilience & Error-Path Zeroization (`stream/`, `utils/prompt.rs`, `utils/random.rs`, `cli/keygen_cmd.rs`, `cli/mac_cmd.rs`)**: Added `ErrorKind::Interrupted` retry loops across streaming/file readers; guaranteed buffer zeroization on error in `encrypt_stream_core`, `hash_keyfile`, `read_hidden_passphrase`, `prompt_once`, `fill_random`, and `generate_key`; enforced `MIN_CHUNK_SIZE` and overflow-checked byte counters in streaming decrypt/encrypt.
- **CLI Parser Hardening (`cli/args.rs`, `cli/vault_cmd.rs`)**: Rejected extra unexpected args on `keygen`/`bench`/`audit`/`hash`, rejected combining `--pass` with `--pass-prompt`, rejected empty `--pass ""`, rejected unused `--name`/`--value` flags on `vault` subcommands, added `--` end-of-options support for text/hash/MAC commands, and added `Drop` zeroization for `VaultAction` secrets plus error-path passphrase wiping.
- **WilisSign, WilisSplit & Sponge Hardening (`sign/`, `split/shamir.rs`, `xof/`, `mac/`, `aead/encrypt.rs`, `ratchet/`)**: Validated `leaf_index < 2^height` during `Signature::from_bytes`, guarded `VerifyingKey::verify` against shift overflow on manually constructed invalid heights, zeroized temporary secret buffers across `SigningKey`, `Share::encode_string`/`decode_string`, `split_secret` error path, `WilisXof::finish_absorb`, `derive_subkey`, and `aead::encrypt_blocks`.
- **Spec, Security Policy & CI Hardening (`SPECIFICATION.md`, `SECURITY.md`, `.github/workflows/`)**: Synced domain separator table (`DOMAIN_XOF`, `DOMAIN_MAC`, `DOMAIN_RATCHET`) and threat model; enforced `RUSTFLAGS="-D warnings"`, `python3 -B`, and live C99 `cc -std=c99 -Wall -Wextra -Werror` header verification in CI; included `CHANGELOG.md` in CI release bundles.

## [0.4.1] - 2026-11-23

### Bug Fixes & Full-Codebase Security Audit Pass
- **Cryptographic Domain Separation (`xof/sponge_xof.rs`)**: Fixed empty-vs-non-empty domain label collision by unconditionally length-prefixing `domain_label` (absorbing `0u64` when empty). Fully compatible with all existing non-empty labels (`WilisKEM`, `WilisRatchet`).
- **Base64 Canonical Padding (`utils/base64.rs`)**: Enforced strict RFC 4648 zero trailing padding bits (`(v1 & 0x0F) == 0` for `==`, `(v2 & 0x03) == 0` for `=`), eliminating Base64 malleability.
- **Shamir Share Validation (`split/shamir.rs`)**: Fixed missing `index <= total` bounds check in `Share::from_bytes`, enforced `s.total == total`, and verified all extra shares (`shares[k..]`) lie on the exact reconstructed Lagrange polynomial so corrupted backup shares are never silently accepted.
- **Ratchet Counter Overflow Protection (`ratchet/session.rs`)**: Replaced `wrapping_add` on `send_counter` with `checked_add`, rejected `packet.counter == u64::MAX` before `counter + 1` in `decrypt_packet` (blocking replay wrap-around), and zeroized `temp_chain`/`c_a`/`c_b`/`msg_key` stack intermediates.
- **In-Place Truncation & Clobber Prevention (`cli/file_cmd.rs`, `cli/kem_cmd.rs`, `cli/sign_cmd.rs`, `archive/pack.rs`)**: Blocked `--in == --out` across file encryption/decryption, public-key, and signing commands (preventing overwriting input or `.wsk` secret key files), prevented placing a directory archive inside its own source directory, and switched file outputs to atomic sibling `.tmp` writes with error cleanup so existing files are never clobbered on authentication failure or wrong passphrases.
- **Owner-Only Secret Key Permissions & Vault Hardening (`utils/zeroize.rs`, `cli/sign_cmd.rs`, `cli/kem_cmd.rs`, `vault/store.rs`)**: Added `write_secret_file` enforcing strict `0600` (`rw-------`) Unix permissions on both newly created and overwritten `.wsk`, `.wks`, and vault files; fixed 32-bit length-addition overflow & empty-key handling in `Vault::from_bytes`; guaranteed vault secret zeroization on overwrite, delete, and error paths.
- **WOTS+ Stateful Leaf Safety (`sign/keypair.rs`)**: Moved OS RNG randomizer generation before incrementing `next_index` (so RNG failure never burns a one-time signature leaf) and validated `next_index <= 2^height` during `SigningKey::from_bytes`.
- **Deep Memory Zeroization Sweep**: Added volatile memory zeroization across `WilisHash` drop buffer, `WilisAEAD` finalize/decrypt stack intermediates, `WilisMAC` tag halves, `WilisKDF` padded passphrase block & stack key copy, `WilisKEM` CBD entropy & ephemeral secret polynomials (`e`, `r`, `e1`, `e2`, `m_poly`, `su`, `diff`, `ss`), `WOTS+` secret elements, streaming chunk buffers, `WilisDir` packed/decrypted buffers, `prompt.rs` confirm passphrase (with constant-time comparison) & keyfile read buffer, C-FFI secret buffers, and CLI handlers.
- **Audit Edge-Case & Dynamic Versioning Fixes (`audit/`, `cli/bench_cmd.rs`, `cli/args.rs`)**: Guarded `analyze_keystream_randomness(sample_bytes < 256)` and `analyze_bic(0)` against index panic / division by zero, removed dead `flip_counts` and dead `_as_const_buf` helper in `bindings/python/wilis_py.py`, made `wilis bench` return an error on bijectivity failure, and switched CLI/audit headers to `env!("CARGO_PKG_VERSION")`.

## [0.4.0] - 2026-11-23

### Added
- Post-Quantum Module-LWE KEM & Hybrid Public-Key Encryption (`WilisKEM` / `WPKE`), Forward-Secret Messaging Ratchet (`WilisRatchet`), `WilisXOF`, `WilisMAC`, 6-part `wilis audit`, expanded C/Python FFI, and adversarial fuzz test suite.

## [0.3.0] - 2026-11-23

### Added
- Post-Quantum Digital Signatures (`WilisSign` WOTS+ Merkle), Shamir's Secret Sharing (`WilisSplit`), Encrypted Directory Archiver (`WilisDir`), Encrypted Secret Vault (`WilisVault`), native Windows CSPRNG/prompts, C-FFI & Python bindings, and multi-OS CI/Release builds.

## [0.2.0] - 2026-11-23

### Added
- Core `WilisPerm-384`, `WilisAEAD`, hybrid memory-hard `WilisKDF` v2 (16–64 MiB + 2FA keyfile), `WILS` v2 chunked streaming, `WilisHash-256`, scientific `wilis audit`, flat root layout, `SPECIFICATION.md`, `SECURITY.md`, and GitHub Actions CI.
