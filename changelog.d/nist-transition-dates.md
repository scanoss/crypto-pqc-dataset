### Added

- NIST's December 2026 transition dates, by curve and key size
  (<https://csrc.nist.gov/projects/crypto-transitions/timelines>). `NISTDeadline(asset)` gives the
  dates of one finding: P-256 and Ed25519 are deprecated already and disallowed after 2027; P-384,
  P-521, Ed448, RSA and safe-prime DH and MQV from 2048 bits are deprecated after 2028 and
  disallowed after 2032. When a fact is unknown, fits several algorithms or contradicts the one
  stated, it gives the earliest dates that algorithm can have, with `Inferred` set and the unknown
  facts in `Missing`. X25519, X448, secp256k1, Brainpool, SM2, GOST and ISO 9796 signatures
  get no NIST date, since the page does not name them, and a hybrid gets none either.
- RSA PKCS #1 v1.5 encryption is already disallowed, when the metadata states the scheme and that it
  encrypts or transports a key. So are the static RSA suites of TLS (`TLS_RSA_WITH_*`,
  `AES128-SHA`), whatever the key size (RFC 5246, Section 7.4.7.1). PKCS #1 v1.5 of unknown use
  keeps the RSA dates, with `operation` in `Missing`; signatures keep the RSA dates. RSA signatures by
  ANS X9.31 are already disallowed at every key size.
- `DeadlinesOf(asset)` lists every source's current dates for a finding, the soonest first, without the
  superseded NIST IR 8547 ones, and `AssetDeadline.EarliestYear` gives an entry's first year.
- The `nist-transitions` profile, which holds those dates. `Assess` returns one more verdict for the
  public-key algorithms and hybrids it covers. It does not cover hashes and TDEA: for those keep
  the verdict of the profile it supersedes (see "Classification profiles" in the README).
- `Profile.SupersededBy`, set to `nist-transitions` on `nist-ir-8547` and `nist-sp800-131a-r3`.
- `Finding.Asset`: with it `MigrationPriority` dates a finding by its own curve or key size, and sets
  the new `deadline_inferred` and `already_disallowed`. `Priority.Compare` puts an already
  disallowed algorithm before any deadline of the same level. Levels and rules do not change.

### Changed

- `Finding`, `Priority` and `Profile` have new fields, so a struct literal without field names no
  longer compiles: write `Finding{Status: s, Family: f}`, not `Finding{s, f, ...}`. Literals with
  field names need no change.

`Family.Deadlines`, `Family.EarliestDeadline` and a `Finding` without `Asset` still give the NIST IR
8547 dates, which NIST has superseded: a family cannot carry a date that depends on the curve.
