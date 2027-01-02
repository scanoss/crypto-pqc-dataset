# crypto-pqc-dataset

A curated, versioned dataset that says which cryptographic algorithm families a quantum computer
breaks, and by when published guidance says they must be replaced. It ships as a Go package with the
data embedded, so classification works offline and every tool that uses the same version gives the
same answer.

For each algorithm family it records:

- **PQC status:** one of the values below.
- **Aliases:** every CycloneDX 1.7 `algorithmFamily` value except HPKE, plus common algorithm names
  that have no CycloneDX family of their own (`RSA`, `EC`, `X25519`, ...).
- **Deadlines:** a CNSA 2.0 year for the classical signature and key-exchange families, and NIST IR
  8547's deprecation and disallowance years for the families it lists, each with its citation. A
  vulnerable family no source dates has no deadline. NIST superseded the IR 8547 years in December
  2026 with dates by curve and key size: see [The deadline of one finding](#the-deadline-of-one-finding).

| Status | Meaning | Examples |
|---|---|---|
| `vulnerable` | A cryptographically relevant quantum computer breaks it (Shor's algorithm), at any key size. | RSA, ECDSA, ECDH, DH |
| `safe` | A post-quantum algorithm. | ML-KEM, ML-DSA, SLH-DSA |
| `hybrid` | A classical and a post-quantum algorithm combined. | X25519MLKEM768, X-Wing |
| `not_applicable` | Symmetric ciphers, hashes, MACs and KDFs: Grover's algorithm weakens them but breaks nothing outright. | AES, SHA-2, HMAC |
| `unassessed` | Returned for an algorithm the dataset does not recognize. Never stored in the data. | |

A second, independent axis says whether an algorithm is already weak without a quantum computer:
MD5 is `not_applicable` to PQC and classically `broken`. See [Classical security](#classical-security).

It also names elliptic curves and finite-field Diffie-Hellman groups, and carries classification
profiles: one per published list of approved and weak cryptography (NSA, NIST), so a finding gets a
verdict from each list as well as its PQC status. See [Classification profiles](#classification-profiles).

Severity, policy and remediation are out of scope: the dataset states facts, and each consumer
decides what they mean for its users.

## Install

```sh
go get github.com/scanoss/crypto-pqc-dataset
```

Requires Go 1.26 or later.

## Usage

```go
import pqcdataset "github.com/scanoss/crypto-pqc-dataset"

// Classify a finding from its metadata.
family, ok := pqcdataset.Classify(map[string]string{"algorithmFamily": "RSAES-OAEP"})
if ok {
	fmt.Println(family.Name, family.PQCStatus) // RSA vulnerable
}

// Classify a single spelling.
fmt.Println(pqcdataset.StatusOf("ML-KEM-768")) // safe

// Record which dataset produced the verdict.
fmt.Println(pqcdataset.Version())
```

| Function | Purpose |
|---|---|
| `Classify(metadata)` | Classifies a finding from its metadata keys (see below). |
| `Resolve(spelling)` | Maps one spelling to its family, plus a trailing parameter such as a key size. |
| `StatusOf(spelling)` | The PQC status of one spelling, `unassessed` when it does not resolve. Unlike `Classify`, it does not split compound names. |
| `NamesAlgorithm(metadata)` | Reports whether the metadata carries any algorithm identity. |
| `Families()` | Every curated family, sorted by name. |
| `Version()` | The dataset version, to store next to each verdict. |
| `NISTDeadline(asset)` | NIST's current dates for one finding, by its own curve or key size. |
| `DeadlinesOf(asset)` | Every source's current dates for one finding, the soonest first. |
| `Family.Deadline(source)` | The family's deadline from one source (`SourceNISTIR8547`, superseded, or `SourceCNSA2`). |
| `Family.EarliestDeadline()` | The earliest year in the family's deadlines. It does not know NIST's current dates: use `DeadlinesOf` for a finding. |
| `ResolveCurve(spelling)` | Maps a curve spelling, alone or inside a compound name, to its registry row. |
| `ResolveDHGroup(spelling)` | Maps a finite-field group spelling to its registry row and modulus size. |
| `Curves()`, `DHGroups()` | Every named curve and group. |
| `AssetFromMetadata(metadata)` | Builds the `Asset` that `Assess` judges: family, curve, group, parameter set, key size. |
| `Assess(asset)` | One `Verdict` per profile that covers the asset's family. |
| `Profiles()` | Every classification profile, with its issuer, title, citation and effective date. |
| `ClassifyClassical(metadata)` | The finding's classical security: status, deciding family, reason, citations, missing facts and dataset version. |

The package reference is on [pkg.go.dev](https://pkg.go.dev/github.com/scanoss/crypto-pqc-dataset).

## The deadline of one finding

NIST's [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) date an
algorithm by its curve or key size, so a family has no single date: P-256 and P-384 are both ECDSA.
Build the asset from the finding's metadata and ask for its own date:

```go
asset, ok := pqcdataset.AssetFromMetadata(map[string]string{
	"algorithmFamily": "ECDSA", "ellipticCurve": "P-256",
})
if ok {
	if d, dated := pqcdataset.NISTDeadline(asset); dated {
		fmt.Println(d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Inferred) // deprecated 0 2027 false
		fmt.Println(d.Citation, d.URL)
	}
}
```

| Finding | `Status` | `DeprecatedAfter` | `DisallowedAfter` | `Inferred` |
|---|---|---|---|---|
| ECDSA, ECDH, ECMQV or EC on P-224, P-256, K-233, K-283, B-233, B-283; Ed25519 | `deprecated` | 0 | 2027 | |
| The same on K-409, K-571, B-409, B-571 | `deprecated` | 0 | 2032 | |
| The same on P-384, P-521; Ed448; RSA of 2048 bits or more; DH and MQV on a safe-prime group of 2048 bits or more | `approved` | 2028 | 2032 | |
| The same on P-192, K-163, B-163; RSA and DH under 2048 bits; DH with FIPS 186-type parameters (IKE groups 22 to 24); DSA; RSA PKCS #1 v1.5 encryption, as in the static RSA suites of TLS; RSA signatures by ANS X9.31 | `disallowed` | 0 | 0 | |
| ECDSA, ECDH, ECMQV, EC or EdDSA, curve unknown | `deprecated` | 0 | 2027 | yes |
| RSA or DH, size unknown; DH of 2048 bits or more on an unknown group | `approved` | 2028 | 2032 | yes |
| X25519, X448, secp256k1, Brainpool, SM2, GOST, ISO 9796 signatures, any other algorithm, scheme or curve NIST's page does not name | no NIST date | | | |

- **Years** mean what they mean in `Family.Deadlines`: the last year before the change. 2027 is
  allowed through December 31, 2027.
- **Status** is what NIST says until the first of those years passes. `deprecated` with no
  `DeprecatedAfter`, and `disallowed` with no year, are in force already: NIST does not say since when.
- **Inferred** is false only when every fact behind the date belongs to the algorithm it dates. It
  is set when the finding does not state the fact that decides, or states one that fits several of
  its algorithms or none; `Missing` lists what is unknown, with `identity` for a curve or a label of
  some other algorithm. The dates are then the earliest the algorithm could have, and never "already
  disallowed" only because the key could be a weak one. The size of an EC key narrows its unknown
  curve: one of 384 bits is not on P-256. `materialSize` counts only for a key, so the size of a
  nonce or a signature (`materialType`) narrows nothing. Say that the date is inferred wherever it
  is shown.
- **Fields that disagree** give the earliest date any of them supports, as inferred: IKE group 19
  with `ellipticCurve: P-384`, or a P-384 key of 256 bits, is dated as P-256. They never change the
  algorithm: EdDSA with `ellipticCurve: P-384` is EdDSA on an unknown curve.
- **Captured sizes.** `keyLengthCapture` holds the source text of the argument that sets the key's
  size. Only the dates read it (`Assess` and `ClassifyClassical` do not), and only when all of this
  holds; otherwise it changes nothing and the size stays unknown:
  - The finding is RSA and nothing else: each name it has is a whole RSA name (`RSA`, `RSA-PSS`), the
    primitive is `pke` or `signature`, the operation is `keygen` or absent, and no field states a curve,
    a cipher suite, another algorithm or a different `algorithmParameterSetIdentifier`. EC, DSA, DH,
    hashes and hybrids are left out.
  - The value is a plain decimal number, 1024 or more and a multiple of 8. `bits`, `2 * 1024`, `2049`
    and `512`, which can be the bytes of a 4096-bit key, are not read.

  So `1024` is `disallowed` and `2048` has the RSA dates, both certain. Beside a `keyLength` or
  `materialSize` that disagrees, the date is the earliest of the two, inferred.
- **Sizes in names.** A label that is only an algorithm and a number, such as `RSA-2048`, states its
  key's size, and the date is certain. The number in a longer name (`RSA-OAEP-3072`) could be
  something else, so without a size field its date is inferred. Up to 512 it is a digest's
  (`RSA-OAEP-256`) and no size. `RSA/EC` names two options and gets the earlier date, inferred.
- **Curves** are also read from names (`ECDH-secp256k1`), object identifiers (`1.3.132.0.34`), IKE
  group numbers and `algorithmParameterSetIdentifier`, which can name a DH group too (`modp2048`). A
  bare number there is no curve and no size. A curve NIST does not date settles that there is no
  date, and no size brings one back. A name the dataset does not have counts as such a curve when it
  is in CycloneDX's form (`anssi/FRP256v1`); any other word, or a placeholder such as `unknown`,
  leaves the curve unknown.
- **The specific name wins** over a broad family NIST dates: `algorithmFamily: ECDSA` with
  `algorithmName: SM2` gets no date. The family `Classify` gives does not change.
- **Words for elliptic curves.** `EC` or `ECC` alone is a key on an unknown curve. Beside another
  algorithm (`EC-ElGamal`, `EC-Schnorr`, or the family `ECIES`) it is part of that algorithm's name,
  and `hash-to-curve` is a computation: neither gets a date.
- **PKCS #1 v1.5** is read from the algorithm name, `algorithmPadding` or `padding`, and its use from
  the name (`RSAES`, `RSASSA`, a digest), `operation` or `algorithmPrimitive`. Encryption and key
  transport are `disallowed` already and signatures have the RSA dates. When nothing states the use,
  the RSA dates are inferred, with `operation` in `Missing`; the primitive `pke` does not state it.
- **Static RSA suites of TLS** (`TLS_RSA_WITH_*`, `TLS_RSA_PSK_WITH_*`, `AES128-SHA`) are `disallowed`
  already, whatever the key size: their key transport is RSAES-PKCS1-v1_5 by
  [RFC 5246, Section 7.4.7.1](https://www.rfc-editor.org/rfc/rfc5246#section-7.4.7.1). RSA that only
  authenticates (`ECDHE_RSA`, `DHE_RSA`) is a signature and has the RSA dates.
- **No date** (`false`) is a known answer: NIST's page does not name the algorithm or the curve. An
  unknown curve or size gives an inferred date instead. CNSA 2.0 still dates X25519 and X448.
- **New use only.** The dates are for signing and for starting a key establishment. Verifying
  signatures and recomputing keys for data already protected stay allowed as legacy use.
- **Hybrids** have no date: NIST allows these algorithms as one half of an approved hybrid, also
  after they are disallowed on their own. `algorithmFamily: ECDH` beside the name of a key-exchange
  hybrid is its half. A classical group listed beside the hybrid is a fallback and keeps its date.
- **Several algorithms** in one finding, such as an SSH list or a TLS suite, give the soonest date
  among them, each by its own curve. Entries a TLS list switches off (`!secp256r1`) do not count.

`DeadlinesOf(asset)` adds the other sources' dates (CNSA 2.0) and leaves out the superseded IR 8547
ones; its first entry's `EarliestYear()` is the finding's next date.

NIST also disallows key agreement that does not conform to SP 800-56A, which this API does not tell
apart.

[`testdata/nist-shapes.json`](testdata/nist-shapes.json) holds more than a thousand metadata shapes
seen in scanner output with the date each must get and the reason. Add a shape there when a finding
gets a wrong date.

## How classification works

`Classify` reads the metadata keys CycloneDX-style crypto findings use, in this order, and returns
the first family that resolves:

1. `algorithmFamily`
2. `materialAlgorithm` (the algorithm of a key or other crypto material)
3. `algorithmName`
4. `certificateAlgorithm` and `signatureAlgorithm` (a certificate's signature algorithm)
5. the same keys, in the same order, as compound names, see below

A post-quantum family paired with a hybrid is the hybrid. A hybrid KEM such as `X25519MLKEM768` is
usually reported with `algorithmFamily: ML-KEM`, since CycloneDX has no hybrid family, and the pair
in `algorithmName` or the classical half in `classicalAlgorithm`; either one makes it `hybrid`.

Minor versions may read more keys, and so classify findings an earlier version left unassessed; the
order of the keys read today does not change. They may also add statuses, so handle a status you do
not know.

`algorithmName` matters because CycloneDX 1.7 has no generic RSA, EC, DH or X25519 family, so a
finding for one of those can only name it.

Spellings are compared on upper-cased letters and digits only, so `RSASSA-PSS`, `rsassa_pss` and
`RSASSAPSS` are the same. A trailing number is read as a parameter (`RSA-2048`, `ML-KEM-768`) only
for families marked `takes_parameter`, so `RIPEMD-128` never resolves to RIPEMD-160.

A compound name, such as a signature that names its hash or a hybrid that names both halves, is split
on `-`, `_`, `/`, spaces and `with`, and each algorithm in it is resolved. The name is judged by its
riskiest part, so the hash never hides the public-key algorithm:

| Name | Result | Why |
|---|---|---|
| `SHA256-RSA`, `SHA256withRSA` | RSA, `vulnerable` | The hash is `not_applicable`; RSA decides. |
| `RSA-PKCS1v15-SHA256` | RSA, `vulnerable` | Same, in the other order. |
| `Kyber768-X25519` | Hybrid, `hybrid` | A post-quantum and a classical public-key algorithm together. |
| `X25519-ML-KEM-768` | X25519MLKEM768, `hybrid` | A curated hybrid keeps its own row. |
| `AES-256-GCM` | AES, `not_applicable` | Only symmetric parts. |

`Hybrid` is the row for a classical and a post-quantum pair that no curated row names.

### TLS cipher suites

A cipher suite name is read through its components, key exchange, authentication, cipher and MAC
hash, and judged by its riskiest one, as a compound name is. Suites are read in TLS findings (see
below). A name is a suite only when every word is a component, it names a cipher, and it ends with
its MAC hash or AEAD word, so OpenSSL cipher-string keywords (`HIGH`, `DEFAULT`, `!aNULL`,
`@SECLEVEL=2`) stay `unassessed`.

`IsTLSSuite(name)` reports whether a name is a whole suite, not a fragment such as `ECDHE-RSA`.

A TLS finding has `protocolType` `tls`, `ssl` or `dtls` or, with no `protocolType`, carries
`protocolCipherSuites` or names what only TLS names: a protocol version as the whole `algorithmName`
or in `protocolVersion`, an IANA suite in `algorithmName`, or a key agreement over an ffdhe group. A
finding with another `protocolType` (`ssh`, `noise`) is read as any other finding.

Every field of a TLS finding (the identity fields, `protocolCipherSuites` and `protocolVersion`) is
split at `:`, `,`, `;` and whitespace, and list punctuation copied from code is dropped (brackets,
braces, quotes, `[]uint16` and a `tls.` prefix), so `['TLS_AES_128_GCM_SHA256', 'RC4-SHA']` and
`[]uint16{tls.TLS_AES_128_GCM_SHA256}` are read entry by entry. Each entry is read the same way
whatever field holds it: a protocol version, a whole suite, an algorithm, a switched-off entry
(`!RC4`, `-TLSv1`, skipped), the protocol's own name (`TLS`, skipped), or a word that spells nothing
(`HIGH`). A size, version or padding beside an algorithm (`RC4-128`, `RSA-PKCS1-SHA-1`) is part of
it, not an unknown word. A cipher-list entry that is no whole suite (`RC4`, `ECDHE`) selects suites
it does not name, so it never reads better than `unassessed`; an OpenSSL keyword for a key exchange
or authentication (`kRSA`, `EECDH`, `aRSA`, joined by `+` as in `EECDH+AESGCM`) reads as that
family, and `eNULL`, `aNULL` and `EXP` as the NULL, anonymous and export suites they select. A
version keyword in a cipher list (`TLSv1.2`) selects suites and states no protocol version. The
worst entry decides, in a fixed order:

- PQC: `vulnerable`, `unassessed`, `hybrid`, `safe`, `not_applicable`. A word that spells nothing
  counts as `unassessed`, and so do a protocol version and a TLS 1.3 suite when no entry states the
  key exchange (below).
- Classical: `broken`, `deprecated`, `unassessed`, `acceptable`. A broken or deprecated entry still
  decides beside a word that spells nothing, with `identity` in `Missing`.

So `ML-KEM-768` beside the suite `TLS_RSA_WITH_AES_128_CBC_SHA` is `vulnerable` by RSA, and
`TLS_AES_128_GCM_SHA256` beside `RC4-SHA` is `vulnerable` by RSA and classically `broken` by RC4.
On a tie the first entry in field order decides, an algorithm before a protocol version. When the
result comes from a cipher suite rather than the finding's own algorithm name, the classical
`Reason` names the suite, so ECDH on a finding named `AES-128-GCM` is explained.

| Name | Result | Why |
|---|---|---|
| `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `ECDHE-RSA-AES128-GCM-SHA256` | ECDH, `vulnerable` | ECDHE and RSA are quantum-vulnerable. |
| `AES256-SHA`, `DES-CBC3-SHA` | RSA, `vulnerable` | An OpenSSL name with no key-exchange word is RSA key transport. |
| `TLS_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` | `unassessed` | A TLS 1.3 suite names no key exchange. rustls prefixes its TLS 1.3 suites with `TLS13`. |
| `TLS_SM4_GCM_SM3`, `TLS_SM4_CCM_SM3` | `unassessed` | The RFC 8998 TLS 1.3 suites, read like any other. |
| `PSK-AES128-CBC-SHA` | AES, `not_applicable` | A pre-shared key is no public-key algorithm. |

A TLS 1.3 suite says nothing about the key exchange: the connection's supported groups decide it.
It counts as `unassessed` unless another entry states the key exchange: a group (`X25519` is
`vulnerable`, `X25519MLKEM768` is `hybrid`), a key-exchange family, a post-quantum KEM, or a suite
that names its key exchange. Classically it is judged by its cipher and hash. A cipher or hash alone
(`AES-128-GCM` in a TLS finding) names no key exchange either, so it is `unassessed` too, unless
another entry states one, as a PSK suite does. A key size or curve is
the finding's own algorithm's, never that of `signatureAlgorithm` or `certificateAlgorithm`.

A protocol version names no key exchange either: TLS 1.3 negotiates a group the finding does not
state, and older versions offer no post-quantum one. It counts as `unassessed` on the same terms, so
a version alone is `unassessed` and `X25519MLKEM768` beside version 1.3 is `hybrid`;
`ClassifyClassical` still judges every version. A version may be written with a space or underscore
(`TLS 1.0`, `SSL_3.0`). In a TLS finding, a bare number in `protocolVersion` is read with
`protocolName` (`SSL`, `TLS` or `DTLS`, any case), else with `protocolType`, else as TLS, taking the
first that has that version: `SSL` and `3.0` is SSL 3.0, `DTLS` and `1.0` is DTLS 1.0, not TLS 1.0,
and `SSL` and `1.0` is TLS 1.0. A protocol label a space apart from a bare number is that version in
`protocolVersion`. In `algorithmName` a version joined to other words by spaces alone is none:
`TLS 1 PRF` is not read as TLS 1.0, and `TLS1.2 PRF` names no version and makes no TLS finding. A
list (`TLSv1,TLSv1.2`) is read entry by entry, its versions included; a version written with a space
inside a list in `algorithmName` is not read.

OpenSSL names its suites key exchange first and leaves it out for RSA key transport, so an OpenSSL
name that opens with no key exchange is RSA. That reading holds only when every cipher and MAC is
spelled as OpenSSL spells its own (`AES128`, `DES-CBC3`, `RC4-64`, `SHA256`): `AES-256-GCM` or
`Serpent-CBC-SHA256` is no OpenSSL suite. [`tls.yaml`](tls.yaml) lists the OpenSSL cipher and MAC
spellings that let a name with no key exchange be read as RSA key transport, and the words a suite
spells differently from a family (`DSS`, `EDH`, `ADH`, `NULL`, `EXPORT`, `anon`).

A finding stays `unassessed` when its algorithm is only known at runtime (a name read from
configuration, a key in a hardware module) or the dataset does not curate it yet. HPKE is
`unassessed` on purpose: its status depends on the KEM it uses.

## Classification profiles

```go
asset, ok := pqcdataset.AssetFromMetadata(map[string]string{
	"algorithmFamily": "ECDSA", "algorithmName": "ECDSA-P-256-SHA-256",
})
for _, v := range pqcdataset.Assess(asset) {
	fmt.Println(v.Profile, v.Outcome, v.Clause)
	// nsa-pp-26-4956 disallowed Action 1: flag elliptic curves other than P-384 or P-521 ...
	// cnsa-2.0 deprecated ...
	// cnsa-1.0 disallowed ...
	// nist-ir-8547 deprecated Table 2: ECDSA, deprecated after 2030, disallowed after 2035
	// nist-sp800-131a-r3 approved Table 3: ECDSA generation at 128 bits or more ...
	// nist-transitions deprecated ECDSA, ECDH and ECMQV on P-224, P-256, ...
}
```

A profile encodes one published list. Its verdict on an asset is one of:

| Outcome | Meaning |
|---|---|
| `approved` | The list approves it. |
| `deprecated` | The list deprecates it after `DeprecatedAfter`, or disallows it after `DisallowedAfter`; a zero date is a milestone the list does not set. |
| `disallowed` | The list disallows it, or flags it as not approved. |
| `unverified` | The list's decision depends on a fact the finding does not carry, listed in `Missing`: `curve`, `dh_group`, `parameter` or `key_bits`, or a fact a scan never sees, `operation` (key agreement or signature) or `use_case` (the deployment's protocol or interoperability needs), or `identity` when the finding's own fields do not state one algorithm with one consistent set of facts (see "The approval gate"). An ECDSA finding with no curve is unverified under NSA PP-26-4956, never approved. |

A profile gives no verdict on a family none of its rules names; CNSA 1.0, for example, says nothing
about ML-KEM. The profiles cover public-key algorithms, plus TDEA and SHA-1 in SP 800-131A;
symmetric key sizes and hash sizes are not judged yet.

| Profile | Source |
|---|---|
| `nsa-pp-26-4956` | NSA, *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956 (December 2026): the Action 1 inventory list, Actions 2 and 3, and the Appendix tables. |
| `cnsa-2.0` | CNSS Policy 15 (March 2025), as reproduced in PP-26-4956 Appendix Table I, with the PP-22-1338 timing. The citation is secondary: cnss.gov was not reachable. |
| `cnsa-1.0` | CNSS Policy 15 (October 2016), as reproduced in PP-26-4956 Appendix Table II. Secondary citation, as for `cnsa-2.0`. |
| `nist-ir-8547` | NIST IR 8547 (October 2026), Tables 2 to 5: for keys of 112 bits or more, the same quantum schedule `pqc_status` deadlines carry. Hybrids are approved only where Sec. 3.2.1 allows them today (an SP 800-56A ECDH half). |
| `nist-sp800-131a-r3` | NIST SP 800-131A Rev. 3 initial public draft (October 2024): the classical transitions. |
| `nist-transitions` | NIST, [Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (December 30, 2026): the current dates by curve and key size. Its public-key and hybrid rows only; TDEA and hashes are not encoded. |

`nist-transitions` is where the dates of `NISTDeadline` live; no other file repeats them. NIST says
its page supersedes IR 8547 and SP 800-131A, so those two profiles carry `SupersededBy:
"nist-transitions"`. They still say what their documents say; where both judge a finding, the
current one is the one to act on.

The coverage is partial, so do not drop the superseded profiles. For each finding, use the
`nist-transitions` verdict when `Assess` returns one; when it does not, keep the superseded profile's.
SHA-1 and TDEA, for example, have a verdict from `nist-sp800-131a-r3` only. A hash or cipher with no
verdict from any NIST profile is not judged, which is not an approval.

### Facts an asset carries

`AssetFromMetadata` uses the family `Classify` gives. It reads facts only from the asset's own
fields: `algorithmFamily`, `materialAlgorithm`, `algorithmName`, `ellipticCurve`, `materialCurve`,
`curve`, `keyLength`, `materialSize` and, for a post-quantum family, `algorithmParameterSetIdentifier`.
`certificateAlgorithm` and `signatureAlgorithm` name other assets and never give this one a curve
or a size. It gathers every fact from every own field first, and a fact is known only when all of
them agree; any disagreement leaves it unknown, and a verdict that needs it is `unverified`.

- **Curve:** each curve field must be one curve's spelling (`P-384`, `secp384r1`, `nist/P-384`).
  Each name states the curves it spells (`ECDSA-P-384`). A hybrid's row curve counts only when the
  asset is that hybrid: `SecP384r1MLKEM1024` states P-384, but its curve is no fact about an ECDSA
  key. `ECDSA` with `ellipticCurve: P-384` and `materialCurve: P-256`, `X25519` with
  `ellipticCurve: P-384`, and `ECDSA-P-256-P-384` all have no curve. Never
  `algorithmParameterSetIdentifier`, which is the hash size on `ECDSA-SHA384`.
- **DH group and key size:** `keyLength`, `materialSize` and, on DH only, the groups the names
  spell. `RSA-ffdhe4096` has no key size; `ffdhe2048-ffdhe4096` has neither group nor size. A
  number in the name never gives the size (the 256 in `RSA-OAEP-256` is the hash), but one that
  differs from the size fields leaves it unknown: `RSA-2048` with `keyLength: 4096`.
- **Parameter:** the trailing number of a name of the same family (`ML-KEM-768`), and
  `algorithmParameterSetIdentifier` for a post-quantum family. A name that gives another
  post-quantum family a parameter (`ML-DSA-87` beside ML-KEM) leaves it unknown.

### Names that hold several algorithms

An SSH or TLS list (`ecdh-sha2-nistp384,mlkem768x25519-sha256`, split on `,`, `;` and `:`), a
hybrid beside another algorithm (`ECDSA-P521-X25519MLKEM768`) and an own field that names another
family (`algorithmFamily: ECDSA` with `materialAlgorithm: SecP384r1MLKEM1024`) give the asset
`Parts`, each judged on its own name with the asset's curve and size fields. Each profile gives the
least favorable verdict across the asset and its parts, ranked `disallowed`, `unverified`,
`deprecated`, `approved`, the earlier date first. A profile approves only when it approves every
part; one that approves some and does not judge another, as CNSA 1.0 and ML-KEM, gives no verdict.
A part that names no known algorithm (`ext-info-c`) or only a hash or a cipher is not judged. Two
names that refine one algorithm are not parts: `ML-KEM` beside its hybrid, or a bare curve beside
ECDH or ECDSA.

The asset itself is judged too, so a list whose entries are each approved but name different curves
(`ecdh-sha2-nistp384,ecdh-sha2-nistp521`) is `unverified`: the list as a whole states two curves.

### The approval gate

An approval of an asset built by `AssetFromMetadata` stands only when its own fields, read
closed-world, state one algorithm and one consistent set of facts. The fields read are
`algorithmFamily`, `materialAlgorithm`, `algorithmName`, `classicalAlgorithm`, `ellipticCurve`,
`materialCurve`, `curve`, `keyLength`, `materialSize` and `algorithmParameterSetIdentifier`. A name
is split into words on every character that is not a letter or a digit (any punctuation, a
non-breaking space, a dash, a fullwidth comma) and on `with`, and each run of words must spell a
family, a curve, a DH group or a cipher mode. The approval becomes `unverified`, missing `identity`,
when:

- a word spells nothing (`ecdh-sha2-nistp384,ext-info-c`, `ssh-ed25519`), or a name holds a
  character no reader sees: a combining mark, a zero-width space, a soft hyphen, a control character;
- a hash or a cipher word carries a number (`SHA2-1024`, `AES-768`, `KMAC-521`): read as one, the
  number would state no fact, so it is no spelling. A hash's own name (`SHA384`, `SHA3-256`) is one;
- a number is two words read together (`RSA-30-72`, `ML-KEM-512-1024`) unless the dataset spells it
  that way (`DH-2048-224`), or a post-quantum number is none of the family's parameter sets
  (`ML-KEM-10241`, `ML-DSA-5`, `keyLength: 384` on ML-KEM);
- the fields name two public-key algorithms (`ECDSA-P-384-RSA-1024`, `ML-DSA-87-SLH-DSA`,
  `ecdh-sha2-nistp256|ecdh-sha2-nistp384` with its two curves, `ECDH-P-384` beside
  `materialAlgorithm: ffdhe2048`, the dataset's own `RSA/ECDSA` alias, or a TLS suite with RSA
  authentication). A bare curve or EC key beside ECDSA, ECDH or MQV (the families the profiles approve
  by curve) or beside a hybrid with one curve, a hybrid's own halves beside it, and hashes and
  ciphers are no second algorithm. Beside anything else, such as EdDSA, ECIES or Paillier, EC is a
  second algorithm;
- `classicalAlgorithm` names a post-quantum algorithm or a hybrid (`Kyber` or `ML-KEM-1024` beside
  `SecP384r1MLKEM1024`);
- they state two curves, including the curve of an IKE group number (`DH19-P384`: group 19 is P-256);
- a size disagrees with the curve's `bits` (`ellipticCurve: P-384` with `keyLength: 256`), with
  the parameter set (`ML-KEM-1024` with `keyLength: 512`) or with another size, or a curve sits
  beside a finite-field or post-quantum key (`DH16-P-256`);
- `keyLength` or `materialSize` is not a bare positive integer (`1024 `, `1024bits`, `1,024`,
  `0x400`), or `algorithmParameterSetIdentifier` is neither that nor one curve;
- the facts read this way are not the ones the asset carries.

The gate never gives another verdict and never adds an approval. Every other verdict comes from the
rules above.

### Changing a list

Edit [`profiles.yaml`](profiles.yaml) and add rows to that profile's table in `profiles_test.go`;
no Go code changes. Each profile has an `id`, `issuer`, `title`, an https `citation`, a
`citation_kind` (`primary` when it cites the issuing document, `secondary` otherwise), an
`effective` date, `superseded_by` when another profile replaces it, and ordered `rules`. A rule
names `families` (family names, not aliases) or
`statuses` (`vulnerable`, `safe`, ...), may add conditions on `curves`, `dh_groups`, `parameters`,
`min_key_bits` and `scheme` (`pkcs1-v1_5-encryption`), and gives an `outcome` (`approved`, `deprecated` with `deprecated_after` or
`disallowed_after`, `disallowed`, or `unverified` with the `missing` facts the source decides by)
and the `clause` of the source it encodes.

The first rule whose family and conditions match decides. When a rule names the asset's family but
a condition needs a fact the asset lacks, the verdict is `unverified`, so an approval placed before a
catch-all can never fire on missing data. Loading fails on an unknown key, an unknown family, curve
or group, a misplaced date, and a rule an earlier unconditional rule always decides first.

## Classical security

```go
a, ok := pqcdataset.ClassifyClassical(map[string]string{
	"algorithmFamily": "RSA", "algorithmName": "SHA1withRSA", "keyLength": "2048",
})
fmt.Println(ok, a.Status, a.Family, a.Missing) // true broken SHA-1 []
for _, c := range a.Citations {
	fmt.Println(c.Document, c.Section, c.URL)
}
```

`ClassifyClassical` reads the metadata `Classify` reads and returns a `ClassicalAssessment`:

| Field | Meaning |
|---|---|
| `Status` | `broken`, `deprecated`, `acceptable` or `unassessed`, below. |
| `Family` | The family that decided the status. |
| `Component` | What decided the status when it is no family: a protocol version (`TLS 1.0`) or a cipher suite property (`null-cipher`, `export`, `anonymous`, `static-rsa`). |
| `Reason` | Why, in English. |
| `Citations` | `Document`, `Section` (empty when the whole document is cited) and an https `URL`; never empty on `broken` and `deprecated`. |
| `Missing` | Facts an algorithm in the finding needed and lacked: `key_bits`, `curve`, or `identity` for a word that spells no known algorithm. |
| `DatasetVersion` | The `Version()` that produced it. |

| Status | Meaning |
|---|---|
| `broken` | A published practical attack breaks the property the algorithm is used for. It must not be used. |
| `deprecated` | A cited authority disallows it or restricts it to legacy use, or a published attack limits it to legacy, low-volume use (64-bit block ciphers). |
| `acceptable` | No rule rules it out at the size the finding states. |
| `unassessed` | The dataset does not know the algorithm, has no classical rule for its family yet, or needs a fact the finding does not carry. Never stored in the data. |

`ok` is false exactly when `Classify`'s is and, on a TLS finding, no entry is known; the assessment
is then `unassessed`, still with the dataset version. A minor version may add statuses, so handle a
value you do not know.

How a finding is read:

- **Every algorithm counts.** Each algorithm the own names spell (`algorithmFamily`,
  `materialAlgorithm`, `algorithmName`; a certificate's `certificateAlgorithm` and
  `signatureAlgorithm` only when those spell none) is judged, and the most severe decides:
  `MD5withRSA` is broken whatever the RSA key size. The ranking is `broken`, `deprecated`,
  `unassessed`, `acceptable`: a cited deprecation is a fact about the finding, an algorithm that
  could not be judged only may be worse, and `Missing` then says the status is a lower bound.
- **Facts are never guessed.** RSA and DH are judged by the key size from `keyLength` or
  `materialSize`, or a named DH group (`ffdhe2048`, `DH14`); elliptic-curve families by the curve from
  `ellipticCurve`, `materialCurve`, `curve` or the name. These are the facts `AssetFromMetadata`
  agrees on, so a number in the name is never a key size (`RSA-2048` alone is `unassessed`, missing
  `key_bits`) and two fields that disagree state nothing.
- **SHA-1 and MD5 by use.** A hash beside HMAC, HKDF, PBKDF2, PBES2, PBMAC1 or a hash DRBG in the
  same name (`HMAC-SHA1`, `HmacSHA1`, `PBKDF2WithHmacSHA1`), or with an `algorithmPrimitive` of
  `mac`, `kdf` or `drbg`, is a keyed use and `deprecated`. Anything else, a bare `SHA-1` included,
  cannot be told apart from a signature or a collision-resistant use, so it reads as one: `broken`.
- **Modes only when stated.** ECB is read from `algorithmMode` or a word of the name
  (`AES/ECB/PKCS5Padding`). A finding that states no mode is judged on its cipher alone.
- **Ties.** When several algorithms or components share the worst status, `Classify`'s family
  decides, else the first in the name: `EXP-RC4-MD5` is broken by `export`, not by RC4. When
  `Classify` gives no family, an algorithm beats a protocol version: `AES` beside TLS 1.2 is
  `acceptable` by AES.
- **Cipher suites by component.** A suite is judged by its worst component. Its hash is keyed, used
  in HMAC or in the PRF or HKDF, so the `SHA` of `AES256-SHA` (HMAC-SHA1) is `deprecated`, not
  `broken`. The curve and key sizes are negotiated, never in the name, so an ECDHE or RSA suite is
  `unassessed`, missing `curve` or `key_bits`, unless another component is worse.
- **Protocol versions.** A version in a TLS finding's fields (`TLSv1.2`, `SSLv3`, or `protocolName`
  or `protocolType` and `protocolVersion` together) is judged beside every other entry.
- **Unknown words.** A word that spells no algorithm, mode or parameter keeps the finding from being
  `acceptable` (`unassessed`, missing `identity`), but never hides a broken or deprecated part.
  Beside TLS 1.0 or 1.1 such a word gives `deprecated` with `identity` in `Missing`: a floor, not
  the final value.

| Family | Status | Sources |
|---|---|---|
| MD2 | `broken` | RFC 6149 Sec. 6, 7 |
| MD4 | `broken` | RFC 6150 Sec. 6.1, 6.2, 7 |
| MD5 | `broken`; keyed (HMAC-MD5) `deprecated` | RFC 6151 Sec. 2, 2.1, 2.3; RFC 9155 Sec. 2 |
| SHA-1 | `broken`; keyed (HMAC-SHA1, KDFs) `deprecated` | Leurent and Peyrin, *SHA-1 is a Shambles*; SP 800-131A Rev. 2 Table 8; RFC 9155 Sec. 2; NIST SHA-1 retirement (2022); SP 800-131A Rev. 3 ipd Tables 12 and 14 |
| DES | `broken` | FIPS 46-3 withdrawn 2005; RFC 6649 Sec. 4 |
| RC4 | `broken` | RFC 7465 Sec. 1, 2; RFC 8429 Sec. 5 |
| RC2 | `broken` | RFC 8551 Sec. 2.7.2, 6 |
| 3DES (TDEA) | `deprecated` | SP 800-131A Rev. 2 Table 1; SP 800-67 Rev. 2 withdrawn January 1, 2024; Sweet32; RFC 8429 Sec. 6.2 |
| Blowfish, IDEA, CAST5, GOST 28147-89 | `deprecated` (64-bit block) | Sweet32 |
| Skipjack | `deprecated` | SP 800-131A Rev. 2 Table 1 |
| AES, ARIA, Camellia, SEED, SM4, Serpent, Twofish in ECB mode | `deprecated` | SP 800-131A Rev. 3 ipd Sec. 2.2, Table 2 |
| PBKDF1, PBES1 | `deprecated` | RFC 8018 Sec. 5.1, 6.1 |
| Dual_EC_DRBG | `deprecated` | SP 800-131A Rev. 2 Table 3 |
| RSA below 2048 bits | `deprecated` | SP 800-131A Rev. 2 Tables 2 and 5 |
| DH below 2048 bits | `deprecated` | SP 800-131A Rev. 2 Table 4 |
| DSA, any size | `deprecated` | FIPS 186-5 Sec. 4; SP 800-131A Rev. 2 Table 2 |
| ECDSA, ECDH, EC, MQV, ECIES, Brainpool, Schnorr, GOST R 34.10 below 224 bits | `deprecated` | SP 800-131A Rev. 2 Tables 2 and 4 |
| SSL 2.0 | `broken` | RFC 6176 Sec. 2, 3; RFC 9325 Sec. 3.1.1 |
| SSL 3.0 | `broken` | RFC 7568 Sec. 3, 4.1; RFC 9325 Sec. 3.1.1 |
| TLS 1.0, TLS 1.1 | `deprecated` | RFC 8996 Sec. 4, 5; RFC 9325 Sec. 3.1.1 |
| DTLS 1.0 | `deprecated` | RFC 8996 Sec. 6; RFC 9325 Sec. 3.1.2 |
| NULL cipher suites (no confidentiality), `TLS_NULL_WITH_NULL_NULL` too | `broken` | RFC 9325 Sec. 4.1 |
| Export cipher suites | `broken` | FREAK (e.g. CVE-2015-0204 in OpenSSL); Logjam (CVE-2015-4000); RFC 9325 Sec. 4.1 |
| Anonymous cipher suites (no authentication) | `broken` | RFC 5246 Appendix A.5, F.1.1.1; RFC 8422 Sec. 2 (ECDH_anon); RFC 8446 Appendix C.5; NIST SP 800-52 Rev. 2 Sec. 3.3.1 |
| Static RSA cipher suites (RSA key transport, RSA_PSK and `kRSA` too; no forward secrecy) | `deprecated` | RFC 9325 Sec. 4.1; RFC 4279 Sec. 4 |

Acceptable: RSA and DH from 2048 bits, the elliptic-curve families above from 224 bits, EdDSA,
secp256k1 and SM2, SHA-2, SHA-3, BLAKE2, BLAKE3, SM3, Streebog, Ascon, the block ciphers above in any
other mode, ChaCha20, Salsa20, HMAC, KMAC, CMAC, GMAC, Poly1305, HKDF, PBKDF2, PBES2, PBMAC1,
SP800-108, Argon2, bcrypt, scrypt, yescrypt, the NIST DRBGs, the post-quantum families, the
hybrids, TLS 1.2, TLS 1.3, DTLS 1.2 and DTLS 1.3. Every other family is `unassessed` until a cited rule covers it;
`classical_test.go` lists them, so a new family needs a rule or a line there.

### Changing the classical rules

Edit [`classical.yaml`](classical.yaml) and add rows to the tables in `classical_test.go`; no Go code
changes. `sources` names each cited document (`document`, https `url`); `keyed_families` lists the
families that make a hash beside them a keyed use; each rule names `families` (family names, not
aliases), or `protocols` or `markers` (the names in `tls.yaml`, which take no conditions). A family
rule may add `min_key_bits`, `min_curve_bits`, `modes` or `keyed: true`. Every rule gives a `status`,
a `reason` and, unless it is `acceptable`, `citations` (`source`, optional `section`). The first rule
of a family whose conditions hold decides; one that needs a missing key size or curve makes the
family `unassessed`. Loading fails on an unknown key, family, mode or source, a stored `unassessed`,
a broken or deprecated rule without a citation, a source no rule cites, and a rule an earlier
unconditional rule always decides first.

## Data

The data lives in [`dataset.yaml`](dataset.yaml) and is embedded at build time.

| Key | Meaning |
|---|---|
| `version` | The dataset version; it matches the release tag without the `v`. |
| `source_vintage` | The edition of the cited standards the rows were reviewed against. |
| `deadlines` | Named, cited schedules: `source`, any of `deprecated_after`, `disallowed_after` and `migrate_by` (absent when the source sets none), and `citation`. |
| `families[].name` | The canonical family name. |
| `families[].pqc_status` | `vulnerable`, `safe`, `hybrid` or `not_applicable`. |
| `families[].aliases` | Other spellings of the family. |
| `families[].takes_parameter` | Whether a trailing number is a parameter, such as a key size. |
| `families[].deadlines` | Keys of `deadlines` entries, at most one per source; a family gets only the schedules its source states for it. NIST's current dates depend on the curve or key size and are in `profiles.yaml`. |
| `families[].kind` | Vulnerable families only: `signature`, `key-agreement` or `dual`, what the family is used for. The migration path falls back to it when a finding does not say its operation. |
| `families[].curve` | Hybrids only: the registry curve of the classical half, such as `nist/P-384` on `SecP384r1MLKEM1024`. A hybrid's spelling is never a curve alias. |
| `curves[].name` | The CycloneDX 1.7 `ellipticCurve` spelling, such as `nist/P-256`. |
| `curves[].class` | `weierstrass`, `montgomery`, `edwards`, or `pairing-friendly` for a curve built for pairings. |
| `curves[].bits` | The key size: a `keyLength` or `materialSize` beside the curve must state it for an approval to stand. It is the bit length of the field size, the number in a NIST, SEC 2, X9.62 or Brainpool name: the field degree `m` on a binary-field curve (`sect163k1`, `c2pnb208w1`), never the bit length of the group order (`secp160r1` has a 160-bit field and a 161-bit order). |
| `curves[].aliases` | Other spellings: SECG, X9.62, SSH, JOSE and library names. |
| `dh_groups[]` | A finite-field group: `name`, modulus `bits`, defining `source` and `aliases`. |

A spelling may belong to one family only; loading fails otherwise. Tests require every CycloneDX 1.7
`algorithmFamily` value except HPKE to resolve, so any other family a CycloneDX producer can emit is
classified. That vocabulary, in `testdata/cyclonedx-1.7-algorithm-families.txt`, is the
`algorithmFamily` enumeration of the CycloneDX 1.7 specification.

The classical status reads [`classical.yaml`](classical.yaml), described in
[Changing the classical rules](#changing-the-classical-rules).

Cipher suites and protocol versions read [`tls.yaml`](tls.yaml): the suite prefixes, endings, words
and markers, the OpenSSL cipher and MAC spellings that let a name with no key exchange be read as
RSA key transport and the marker every RSA key transport suite carries, the cipher-string keywords,
the families that state a key exchange, and each protocol version's spellings. Loading fails on an
unknown key, family or marker, a word or keyword listed twice, and a spelling of two versions.

The migration path reads [`migration.yaml`](migration.yaml): the path for a known primitive and
operation, cited key and signature sizes, and the rule set's libraries that implement JOSE/JWT,
with their purls. Every row cites its source.

### Migration path

`MigrationPath` says what moving one quantum-vulnerable finding to ML-KEM / ML-DSA takes:

| Path | Meaning |
|---|---|
| `upgrade` | The crypto is in a dependency that ships ML-KEM / ML-DSA: bump it to that version, or, when it is already there, switch to the algorithm. |
| `swap` | Replace the algorithm; the sign/verify shape stays. |
| `redesign` | The API shape changes (key agreement or key transport → KEM). |
| `blocked` | No PQC alternative yet in the dependency or library. |

A finding inside a dependency is `upgrade` or `blocked`, from `libraries.yaml`, looked up by the
dependency's purl in any case; without a purl its support is unknown and the path is `blocked`. A finding in the
project's code takes its path from its primitive and operation; when the operation is unknown, from
the family `kind`, with `inferred` set. `size_risk` is `jwt` for a use inside a JOSE/JWT library.
`ComponentPath` returns a component's worst path and the count per path. Findings that are not
`vulnerable` get no path.

### Migration priority

`MigrationPriority` says how soon one quantum-vulnerable finding should migrate, from whether the
project's code reaches it and what the finding is used for. A finding read from a configuration
file, certificate or key has no call path: its reachability is `configured`, declared in a file but
not verified as deployed, and it is ranked by its use, with `Finding.AssetType` (a key or certificate
is `certificate` or `related-crypto-material`) and `Finding.HybridOffered`:

| Level | Rule | Meaning |
|---|---|---|
| `P1` | `reachable_key_exchange` | Reachable key exchange or encryption: data recorded today can be decrypted later. |
| `P1` | `reachable_use_unknown` | Reachable, but the finding does not tell its use: ranked as key exchange. |
| `P2` | `reachable_signature` | Reachable signature. |
| `P3` | `unreachable` | Not reached by the project's code. |
| `P3` | `reachability_unknown` | Reachability unknown, or a value outside `reachable` / `unreachable` / `unknown` / `configured`. |
| `P1` | `configured_key_exchange` | Declared key exchange or group with no hybrid or post-quantum group beside it. A finding of unknown use that is no key or certificate is ranked here too (RSA, a suite, an unknown family), unless it is a group family beside a hybrid. |
| `P2` | `configured_classical_fallback` | Declared key exchange, or a finding of unknown use that is no key or certificate, listed beside a hybrid group (`HybridOffered`) and whose family is one a TLS group resolves to (EC, ECDH, DH, Brainpool, SM2): used only with peers that lack the hybrid. RSA beside a hybrid stays `configured_key_exchange`. |
| `P2` | `configured_signature` | Declared certificate signature, or a certificate public key or private key of a signature family; a key or certificate whose family does not say its use ranks here. A key-exchange key (X25519) ranks as `configured_key_exchange`. For RSA the reason says recorded traffic is exposed only where RSA key-exchange suites (`TLS_RSA_*`) are enabled. |

The use comes from the primitive (`signature`; `key-agree`, `kem`); for `pke` or any other
primitive, from the operation (`sign`, `verify`; `encrypt`, `decrypt`, `encapsulate`,
`decapsulate`); else from the family `kind`. A `dual` or unknown family with neither is an unknown
use. `rule` is a stable code for consumers that translate the English `reason`. The priority also
carries the earliest deadline year and the migration path. Set `Finding.Asset` to what
`AssetFromMetadata` gives, and the year is the finding's own, from `DeadlinesOf`, with
`deadline_inferred` when its curve or size is unknown and `already_disallowed` when NIST disallows it
today; without it the year is the family's, which does not include NIST's current dates.
`Priority.Compare` orders a migration plan: level, then the closest deadline (already disallowed
first, none last), then the cheapest path.
`Reachability.Valid` reports whether a value is `reachable`, `unreachable`, `unknown` or
`configured`. Findings that are not `vulnerable` get no priority.

### PQC support per library

[`libraries.yaml`](libraries.yaml) says, for each library the detection rule set covers, whether it offers ML-KEM
(`kem`) and ML-DSA (`signature`). It feeds the `upgrade` and `blocked` migration paths.

| Key | Meaning |
|---|---|
| `library` | The library id, `<lang>/<library>`. |
| `purls` | The library's purls, without a version: a library published as several packages lists each. Two libraries may share a purl only if they say the same about PQC. |
| `kem`, `signature` | `status`: `available`, `planned`, `none` or `not_applicable`. |
| `kem.since`, `kem.apis`, `kem.sources` | Required when `available`: the first version with the API, its fully qualified names and the sources. `planned` requires `sources`. |
| `checked_at` | `YYYY-MM-DD`, not in the future; required for `planned` and `none`. |
| `tls_default_groups` | Optional: the default TLS key-exchange groups per version, newest-first — `since` (version), `groups` (IANA spellings), `sources` (URLs), `note`. `DefaultTLSGroups(purlOrID, version)` answers the newest row the version reaches, and nothing below the oldest row; `ResolveTLSGroup` resolves each group spelling in its key-exchange context. |

Tests keep it complete and current:

- `testdata/crypto-rules-libraries.txt` lists the rule set's libraries: id and purls.
- Every library in that list has an entry, or is listed in `testdata/libraries-pending.txt`, and
  every entry's purls match the list.
- A `planned` or `none` entry checked more than three months ago fails a weekly run, which opens an
  issue, so it is researched again. A pull request fails only for the entries it changes:

  ```sh
  git show origin/main:libraries.yaml > /tmp/libraries-base.yaml
  PQCDATASET_STALE=/tmp/libraries-base.yaml go test -count=1 -run '^TestLibrariesNotStale$' .
  ```

### Sources

- [CNSA 2.0](https://www.nsa.gov/Press-Room/Digital-Media-Center/Document-Gallery/igphoto/2003728741/)
  (NSA, PP-22-1338, September 2022): migrate by 2030 for the classical signature and
  key-exchange families. CNSA 2.0 applies to US National Security Systems and sets its dates by type of system
  (2030 for software and firmware signing and networking equipment, 2033 for most others, 2035 for
  the whole transition); a dataset that only sees the algorithm keeps the earliest.
- [NIST Cryptographic Algorithm Transitions, Transition
  Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (December 30, 2026): dates by
  curve and key size. `testdata/nist-crypto-status.json` records the rows of its
  [catalog](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json)
  (version 0.1.0) that the tests compare the shipped dates with. NIST updates the page; a new version
  needs a new extract.
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), *Transition to Post-Quantum
  Cryptography Standards* (October 2026): Table 2 (digital signatures) and Table 4 (key
  establishment), deprecated after 2030 and disallowed after 2035. Superseded by the page above.

## Contributing

Contributions are welcome, especially data: a family, a spelling or a cited deadline. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to change the data, the tests each change needs and the
pull request process.

## Versioning

Releases follow [Semantic Versioning](https://semver.org/). A new verdict can change what consumers
report, so:

- **Major:** a breaking change to the Go API or to the format of `dataset.yaml`. As Go requires, a
  major version after v1 changes the module path, e.g. `github.com/scanoss/crypto-pqc-dataset/v2`.
- **Minor:** any change that can change a verdict: new families, aliases, statuses or deadlines.
- **Patch:** citation and documentation fixes that change no verdict.

The dataset version in `dataset.yaml`, returned by `Version()`, is always the module version.

## Releasing

1. In a PR, change `dataset.yaml`, bump its `version`, and in `CHANGELOG.md` move the `[Unreleased]`
   entries under a new `## [X.Y.Z] - YYYY-MM-DD` heading. Update the links at the bottom:
   `[Unreleased]` compares `vX.Y.Z...HEAD`, and a new `[X.Y.Z]` line points to the release tag.
2. After merge, tag `vX.Y.Z` on `main`. The release workflow checks that the tag, the dataset version
   and the changelog agree, runs the tests and publishes a GitHub Release. Stale library entries do
   not stop it: the summary of the run says how many there are.

## License

[MIT](LICENSE).
