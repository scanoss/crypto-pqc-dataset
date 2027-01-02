# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The dataset version is the module tag (`vX.Y.Z`) and is exposed by `Version()`.

## [Unreleased]

## [1.9.1] - 2027-01-02

Only RSA findings with a captured key size (`keyLengthCapture`) change. All other results are the same
as in 1.9.0.

**Results you stored with 1.9.0 keep the old dates until they are computed again.** They are refreshed
only when the dataset version goes up, so move to 1.9.1 and recompute what was stored with a lower
`Version()`. The stored metadata is enough; no new scan is needed.

### Fixed

- `NISTDeadline`, `DeadlinesOf` and `MigrationPriority` with `Finding.Asset` read an RSA key size stated
  only in `keyLengthCapture`. RSA 1024 is now `disallowed`; it was `approved` until 2028, inferred. RSA
  2048, 3072 and 4096 keep their years and are no longer inferred. Only a plain number counts, 1024 or
  more and a multiple of 8, on a finding that is RSA and nothing else. Other sizes, such as 512 or
  2049, other text and other algorithms give the same dates as before.

## [1.9.0] - 2027-01-01

On December 30, 2026 NIST replaced the 2030 and 2035 dates of IR 8547 with
[dates by curve and key size](https://csrc.nist.gov/projects/crypto-transitions/timelines). This
release gives each finding its own date.

**The family calls still return the superseded IR 8547 dates**, because one family can have several of
the new ones: `Family.Deadlines`, `Family.Deadline`, `Family.EarliestDeadline`, and `MigrationPriority`
without `Finding.Asset`. For the new dates, build the asset with `AssetFromMetadata` and use
`NISTDeadline`, `DeadlinesOf`, or `MigrationPriority` with `Finding.Asset` set.

### Added

- `NISTDeadline(asset)` gives NIST's current dates for one finding:

  | Algorithm | Deprecated | Disallowed |
  |---|---|---|
  | ECDSA and ECDH on P-256, Ed25519 | already | after 2027 |
  | ECDSA and ECDH on P-384 and P-521, Ed448, RSA and safe-prime DH from 2048 bits | after 2028 | after 2032 |
  | Static RSA TLS suites (`TLS_RSA_WITH_*`, `AES128-SHA`), RSA PKCS #1 v1.5 encryption | | already |

  The README has the full table. If the curve or key size is unknown or contradictory, you get the
  earliest dates that could apply, with `Inferred` set and the unknown facts in `Missing`. Algorithms
  and curves NIST does not list, such as X25519 and secp256k1, and hybrids get no NIST date.
- `DeadlinesOf(asset)` gives the current dates of every source (NIST and CNSA 2.0), the soonest first.
- `Finding.Asset`: set it and `MigrationPriority` uses the finding's own dates. The result has two new
  fields, `DeadlineInferred` and `AlreadyDisallowed`, and `Priority.Compare` puts what is already
  disallowed first within its level. Levels and rules do not change.
- The `nist-transitions` profile: `Assess` returns one more verdict for the public-key algorithms and
  hybrids it covers. It does not cover hashes or TDEA, so keep using the older NIST profiles for those.
  `Profile.SupersededBy` names the profile that replaces an older one.

### Changed

- `Finding`, `Priority` and `Profile` have new fields, so struct literals without field names no longer
  compile. Write `Finding{Status: s, Family: f}`, not `Finding{s, f, ...}`.

## [1.8.0] - 2026-12-29

### Added

- `IsTLSSuite` reports whether a name is a whole cipher suite, so a fragment such as `ECDHE-RSA`
  can be told apart from a suite.
- TLS cipher suite names (IANA and OpenSSL forms) are classified through their components: a
  quantum-vulnerable key exchange makes a suite `vulnerable`, and a TLS 1.3 suite names no key
  exchange, so it is `unassessed` unless another entry of the finding states one.
- In a TLS finding, a cipher or hash alone (`AES-128-GCM`) is `unassessed` like a TLS 1.3 suite,
  not `not_applicable`, unless another entry states the key exchange.
- A TLS finding is read as one list of entries from all its fields, including lists written as code
  and rustls suite names, and judged by its worst entry on both axes. Results for TLS findings change,
  mostly stricter (a PSK suite becomes `not_applicable`, a suite's MAC hash is judged as a keyed
  use); other findings, including other `protocolType`s, read as before.
- A cipher-list keyword that names a key exchange or authentication (`kRSA`, `EECDH+AESGCM`) reads
  as that family; keywords such as `HIGH` stay `unassessed`, and an entry the list switches off
  (`!RC4`, `-RC4`) is skipped. The RFC 8998 SM suites (`TLS_SM4_GCM_SM3`) are read too.
- `ClassifyClassical` judges TLS and SSL protocol versions (SSL 2.0 and 3.0 `broken`, TLS 1.0 and
  1.1 `deprecated`), also when the finding states nothing else, and NULL, export and anonymous
  suites (`broken`). The new `Component` field says which version or suite property decided.
- A protocol version names no key exchange, so like a TLS 1.3 suite it is `unassessed` to PQC unless
  another entry states one; `ClassifyClassical` still judges it, also when written `TLS 1.0`.
- Cipher-list keywords that enable NULL, anonymous or export suites (`eNULL`, `aNULL`, `EXP`) are
  `broken`; a version keyword in a cipher list (`TLSv1.2`) selects suites and states no version.
- A bare `protocolVersion` is read with `protocolName` before `protocolType`, so `SSL` and `3.0` is
  SSL 3.0 (`broken`). DTLS 1.0 is `deprecated` and DTLS 1.2 and 1.3 are `acceptable`, each by its
  own rule, not as the TLS version of the same number.
- `TLS_NULL_WITH_NULL_NULL` is `broken`. A version joined to other words by spaces in
  `algorithmName` (`TLS1.2 PRF`) states no version and no longer makes a finding a TLS finding.
- A key-agreement finding named by a TLS ffdhe group (`ffdhe2048` to `ffdhe8192`) is classified as
  DH, so it is `vulnerable` instead of `unassessed`.
- Static RSA cipher suites (`TLS_RSA_WITH_*`, `TLS_RSA_PSK_WITH_*`, `AES128-GCM-SHA256`, `kRSA`) are
  `deprecated` for their lack of forward secrecy (RFC 9325 Sec. 4.1), reported as the `static-rsa`
  component. They were `unassessed`; a suite already broken stays broken.
- `MigrationPriority` ranks findings declared in configuration files, certificates and keys under
  the new `configured` reachability. Set `Finding.AssetType` and `Finding.HybridOffered` so they are
  ranked by their use.

### Fixed

- `ClassifyClassical` no longer reads a suffixed hash name such as `SHA-256d` or `SHA-512d` as SHA-1. It was
  reported `broken`; it is now `unassessed` with `identity` missing, since the suffix names no known variant.
- `Resolve` now runs in linear time on a spelling ending in a long run of digits. A 1 MiB run used to
  take seconds, so every call that reads a name could be stalled by one oversized value.
- The classical reason for ChaCha20 and Salsa20 no longer quotes the AES text. Their status is
  unchanged.

## [1.7.0] - 2026-12-28

### Added

- 43 standardised elliptic curves the registry lacked, so `ResolveCurve` finds them and a key on a weak
  one is no longer an unknown curve. SEC 2 v1.0: `secp112r1`, `secp112r2`, `secp128r1`, `secp128r2`,
  `secp160k1`, `secp160r1`, `secp160r2`, `secp192k1`, `secp224k1`, `sect113r1`, `sect113r2`, `sect131r1`,
  `sect131r2`, `sect163r1`, `sect193r1`, `sect193r2` and `sect239k1`. NIST K-163 (`sect163k1`) and B-163
  (`sect163r2`), legacy-use only in SP 800-186. The 20 ANSI X9.62 curves over F2m, `c2pnb163v1` to
  `c2tnb431r1`, with OpenSSL's `c2pnb176v1` for `c2pnb176w1`. RFC 5639 `brainpoolP160r1`,
  `brainpoolP160t1`, `brainpoolP192r1` and `brainpoolP192t1`, which also join the `Brainpool` family
  as the eight longer ones were. The ANSI X9.63 spellings (`ansip160r1`, `ansit163k1`, ...) are aliases.
  `bits` of each is the field size, the number in the name (the field degree `m` on a binary-field
  curve), never the bit length of the group order.

### Changed

- A finding on one of the new curves below 224 bits is now `deprecated` by `ClassifyClassical` (it was
  `unassessed`, missing `curve`) and `disallowed` by the profiles that judge a curve, as P-192 already
  was; `secp160r1` is no longer unknown beside P-192. `secp224k1` and the curves of 239 bits or more are
  `acceptable` by size. Every name in the v1.4.0 corpus and in the earlier `curve-neighbours.txt` gets the
  same `Classify`, `ClassifyClassical` and `Assess` result as before.

## [1.6.0] - 2026-12-08

### Added

- Classical security, a second axis beside `pqc_status`: `ClassifyClassical(metadata)` returns a
  `ClassicalAssessment` with a `Status` (`broken`, `deprecated`, `acceptable` or `unassessed`), the
  deciding `Family`, a `Reason`, `Citations` (document, section, URL; never empty on broken and
  deprecated), the `Missing` facts and the `DatasetVersion`. It reads the metadata `Classify` reads,
  judges every algorithm a name spells and reports the most severe, so `MD5withRSA` is broken
  whatever the RSA size. MD2, MD4, MD5, SHA-1, DES, RC4 and RC2 are broken; HMAC-MD5 and keyed
  SHA-1, TDEA, Blowfish, IDEA, CAST5, GOST 28147-89, Skipjack, ECB mode, PBKDF1, PBES1, Dual_EC_DRBG,
  DSA, RSA and DH below 2048 bits and curves below 224 bits are deprecated. A key size or curve the
  finding does not carry is never guessed: the finding is `unassessed`, missing `key_bits` or
  `curve`. The rules live in `classical.yaml`, each broken or deprecated one cited. `Classify`,
  `pqc_status` and the profiles are unchanged.

## [1.5.0] - 2026-12-04

### Added

- Classification profiles in `profiles.yaml`, one per published list:
  `nsa-pp-26-4956`, `cnsa-2.0`, `cnsa-1.0`, `nist-ir-8547` and
  `nist-sp800-131a-r3`. `Assess(asset)` gives one `Verdict` per profile that
  covers the asset's family: `approved`, `deprecated` (with its dates),
  `disallowed`, or `unverified` when the deciding rule needs a fact the
  finding lacks, such as the curve of an ECDSA key. Every rule cites the
  clause it encodes. Changing a list is a YAML edit and a table test.
  `AssetFromMetadata` builds the `Asset` from producer metadata and
  `Profiles()` lists the profiles. `Classify` and `pqc_status` are unchanged.
- `AssetFromMetadata` reads a curve, a key size and a parameter set only from
  the asset's own fields, never from `certificateAlgorithm` or
  `signatureAlgorithm`, and only when every own field that states the fact
  agrees: two curves, a curve field that contradicts the name, or a key size
  that contradicts a DH group leave the fact unknown and the verdict
  `unverified`. A DH group sizes a DH key only, so `RSA-ffdhe4096` has no key
  size. A curve field must be one curve's spelling, and a hybrid's classical
  curve is a fact only about that hybrid.
- An approval gate. `Assess` approves an asset built from metadata only when
  its own fields, every word of every one split on any non-alphanumeric
  character, state one algorithm (or one hybrid) with at most one curve, one
  size and one parameter set. An unknown word, a second algorithm, two curves
  (also the curve an IKE group number such as `DH19` implies), a size that
  contradicts the curve or parameter set, or a `keyLength` that is not a bare
  positive integer turns the approval into `unverified`, missing the new fact
  `identity`. So do a hidden character inside a word, a number carried by a
  hash or cipher word (`SHA2-1024`), numbers from two words read as one
  (`RSA-30-72`), a post-quantum number that is no parameter set of its family,
  EC beside a family other than ECDSA, ECDH, MQV or a one-curve hybrid, and a
  post-quantum name in `classicalAlgorithm`. The gate removes approvals only.
  Curve rows carry `bits`.
- `Asset.Parts`: the entries of an SSH or TLS list, a hybrid beside another
  algorithm, and an own field naming another family. `Assess` gives each
  profile's least favorable verdict across the asset and its parts and
  approves only when the profile approves every part.
- A curve registry (`curves:` in `dataset.yaml`, CycloneDX 1.7 spellings)
  and `ResolveCurve`, which also finds a curve inside a compound name such as
  `ECDSA-P-256-SHA-256` or `Curve25519-XSalsa20-Poly1305`, and never reads the hash size in `ECDSA-SHA384` as a curve. A hybrid's
  spelling is never a curve: the hybrid rows `X25519MLKEM768`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` name their classical curve
  in a new `Family.Curve` field instead. A name that spells two different
  curves resolves to none.
- Finite-field Diffie-Hellman groups (`dh_groups:`): RFC 7919 `ffdhe2048` to
  `ffdhe8192`, RFC 3526 MODP groups 5 and 14 to 18, RFC 2409 groups 1 and 2
  and RFC 5114 groups 22 to 24, with their modulus sizes and the SSH kex
  names that use them, and `ResolveDHGroup`.
- SSH composite ML-DSA host key names (`ssh-mldsa44-ed25519`,
  `ssh-mldsa87-p384` and the other `ssh-mldsa*` composites) resolve to
  `Composite-ML-DSA`, and the OpenSSH kex name `mlkem1024nistp384-sha384`
  resolves to `SecP384r1MLKEM1024`, `mlkem768nistp256-sha256` to
  `SecP256r1MLKEM768`. All are `hybrid`, as before for the SSH names; the
  kex names were unassessed.

### Changed

- A compound name is judged by its riskiest part, as before, and a hybrid
  is recognized only when the whole name, or a whole separator-bounded part
  of it, is a listed spelling. A compound
  that puts a newly listed hybrid spelling beside a classical algorithm now
  names that classical family: `ECDSA-ssh-mldsa44-ed25519` is `ECDSA`,
  `vulnerable`, where v1.4.0 gave the generic `Hybrid`. No name becomes less
  alarming except the newly listed spellings themselves; a test pins this
  against v1.4.0. No asset of the reference scan corpus changes.
- The FIPS 204 and FIPS 205 pre-hash names `HashML-DSA` and `HashSLH-DSA`
  (`HashML-DSA-87-SHA512`, `HashSLH-DSA-SHA2-128s`) classify as `ML-DSA`
  and `SLH-DSA`, `safe`; they classified as `DSA`, `vulnerable`.

## [1.4.0] - 2026-11-16

### Added

- `tls_default_groups` in `libraries.yaml`: per-version default TLS key-exchange
  groups (IANA spellings, newest-first, every row cited), with
  `DefaultTLSGroups(purlOrID, version)` answering the newest row the version
  reaches — by purl or by library id — and nothing below the oldest row. First
  data: go/crypto, rust/rustls, c/openssl, c/aws-lc, java/bouncycastle and
  javascript/node-tls (whose defaults are the bundled OpenSSL's — verified in
  Node's own deps, LTS backports of OpenSSL 3.5 noted), each row verified
  against a tagged upstream source. python/ssl carries no rows (its
  defaults are the linked OpenSSL's) and java/jca none either (keyed by a JDK
  version no scan captures).
- `ResolveTLSGroup`: resolves an IANA TLS supported-group spelling in its
  key-exchange context, so `secp256r1` (and the `prime256v1`/`P-256` spellings
  OpenSSL also accepts) answers ECDH/key-agreement instead of the dual-use EC
  family, and the `ffdhe*` groups answer DH instead of nothing. The GOST TLS
  groups stay unresolved on purpose; `curveSM2` keeps the dual kind as a
  documented limitation until the dataset grows an SM2 key-agreement family.

## [1.3.0] - 2026-11-13

### Added

- `MigrationPriority` ranks a quantum-vulnerable finding `P1`, `P2` or `P3` by reachability and use, with a
  rule code, reason and deadline; `Priority.Compare` orders a migration plan.

## [1.2.2] - 2026-11-12

### Fixed

- A dependency purl in another case than `libraries.yaml`'s now finds its entry. A Go purl with a
  lowercased namespace (`github.com/protonmail/go-crypto`) was reported `blocked` although the library
  supports ML-KEM and ML-DSA.
- A dependency with no purl now reads "PQC support of X is unknown (no purl)" instead of claiming no PQC.

## [1.2.1] - 2026-11-12

### Fixed

- A dependency already at or past the version that ships ML-KEM / ML-DSA is no longer told to upgrade
  to it: the `upgrade` reason now says the version already supports the algorithm and to switch to it.
- A scoped npm purl spelled with a literal `@` (`pkg:npm/@scope/name`), or a purl with qualifiers or a
  subpath but no version, now finds its `libraries.yaml` entry.

## [1.2.0] - 2026-11-12

### Added

- Vulnerable families carry a `kind` (`signature`, `key-agreement` or `dual`), and `migration.yaml`
  holds the cited path rules, key and signature sizes, and JOSE/JWT libraries the migration path reads.
- `libraries.yaml` records ML-KEM and ML-DSA support for every library in the inventory
  (`testdata/crypto-rules-libraries.txt`); a test fails when a library has no entry, so a new one
  needs its entry before a release.
- `MigrationPath` and `ComponentPath` give a vulnerable finding and a component their migration path
  (`upgrade`, `swap`, `redesign` or `blocked`), with `inferred` and `size_risk`.

## [1.1.0] - 2026-11-10

### Fixed

- A hybrid KEM reported with the `ML-KEM` family and the pair in `algorithmName` (or the classical
  half in `classicalAlgorithm`) is now `hybrid`; it was `safe`, so no hybrid finding was ever
  classified as one.

## [1.0.0] - 2026-11-06

### Added

- PQC status per algorithm family (`vulnerable`, `safe`, `hybrid`, `not_applicable`), with
  aliases for the spellings standards, protocols and libraries use.
- Every CycloneDX 1.7 `algorithmFamily` value except HPKE resolves; HPKE stays unassessed because
  its status depends on the KEM.
- Compound names such as `SHA256-RSA` or `Kyber768-X25519` are judged by their riskiest algorithm,
  and a classical and a post-quantum algorithm together are `hybrid`.
- Cited deadlines per source: NIST IR 8547 (October 2026) deprecation and disallowance years for the
  families it lists, and the CNSA 2.0 migrate-by year for the classical signature and key-exchange
  families.
- `Classify` also reads a certificate's `certificateAlgorithm` and `signatureAlgorithm`.

[Unreleased]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.9.1...HEAD
[1.9.1]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.2.2...v1.3.0
[1.2.2]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/scanoss/crypto-pqc-dataset/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/scanoss/crypto-pqc-dataset/releases/tag/v1.0.0
