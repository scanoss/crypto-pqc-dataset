// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// profileCase is one row of a profile's table: an asset from producer
// metadata, the outcome the source gives it, and the clause that says so.
type profileCase struct {
	metadata map[string]string
	want     Outcome
	clause   string
}

func md(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func checkProfile(t *testing.T, id string, cases []profileCase) {
	t.Helper()
	for _, tc := range cases {
		a, ok := AssetFromMetadata(tc.metadata)
		if !ok {
			t.Errorf("%s: %v does not classify", id, tc.metadata)
			continue
		}
		v, found := verdictOf(Assess(a), id)
		switch {
		case tc.want == "" && found:
			t.Errorf("%s: %v = %s, want no verdict", id, tc.metadata, v.Outcome)
		case tc.want == "":
		case !found:
			t.Errorf("%s: %v has no verdict, want %s (%s)", id, tc.metadata, tc.want, tc.clause)
		case v.Outcome != tc.want:
			t.Errorf("%s: %v = %s (%s), want %s (%s)", id, tc.metadata, v.Outcome, v.Clause, tc.want, tc.clause)
		case !strings.Contains(v.Clause, tc.clause):
			t.Errorf("%s: %v decided by %q, want the clause %q", id, tc.metadata, v.Clause, tc.clause)
		}
	}
}

func verdictOf(vs []Verdict, id string) (Verdict, bool) {
	for _, v := range vs {
		if v.Profile == id {
			return v, true
		}
	}
	return Verdict{}, false
}

// NSA PP-26-4956, Action 1 inventory list, Actions 2 and 3, Appendix Tables I and II.
func TestProfileNSAPP264956(t *testing.T) {
	checkProfile(t, "nsa-pp-26-4956", []profileCase{
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-P-256-SHA-256"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmName", "ECDSA-SecP384r1MLKEM1024"), Unverified, "other than P-384 or P-521"},
		{md("algorithmName", "ECDSA-ssh-mldsa87-p384"), Disallowed, "not approved in CNSA 2.0 or CNSA 1.0"},
		{md("algorithmName", "ECDSA-ML-KEM-1024-P384"), Disallowed, "not approved in CNSA 2.0 or CNSA 1.0"},
		{md("algorithmName", "ECDSA-P-256-P-384"), Unverified, "other than P-384 or P-521"},
		{md("algorithmName", "ECDSA-SecP384r1MLKEM1024-P-256"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-P-256", "certificateAlgorithm", "ECDSA-P-384"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmName", "EdDSA-SecP384r1MLKEM1024"), Disallowed, "flag EdDSA"},
		{md("algorithmFamily", "ECDH", "algorithmName", "secp384r1"), Approved, "other than P-384 or P-521"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-521"), Approved, "other than P-384 or P-521"},
		{md("algorithmName", "P-384"), Unverified, "does not say which use"},
		{md("algorithmFamily", "ECIES", "ellipticCurve", "P-384"), Disallowed, "not ECIES"},
		{md("algorithmName", "Curve25519-XSalsa20-Poly1305", "algorithmFamily", "ECIES"), Disallowed, "not ECIES"},
		{md("algorithmFamily", "ECDSA"), Unverified, "other than P-384 or P-521"},
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-SHA384", "algorithmParameterSetIdentifier", "384"), Unverified, "other than P-384 or P-521"},
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmName", "secp256k1"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmFamily", "EdDSA", "algorithmName", "Ed25519"), Disallowed, "flag EdDSA"},
		{md("algorithmFamily", "DSA"), Disallowed, "flag DSA"},
		{md("algorithmName", "HashSLH-DSA-SHA2-128s"), Disallowed, "not approved in CNSA 2.0"},
		{md("algorithmName", "BLS12-381 pairing"), Disallowed, "pairing-based"},
		{md("algorithmName", "Groth16"), Disallowed, "pairing-based"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "bn/bn254"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "prime239v1"), Disallowed, "other than P-384 or P-521"},
		{md("materialAlgorithm", "EC", "materialCurve", "P-384"), Unverified, "does not say which use"},
		{md("algorithmFamily", "DH", "algorithmName", "DH24"), Disallowed, "IKE groups 22-24"},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe2048"), Disallowed, "deprecated Diffie-Hellman groups"},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe3072"), Approved, "minimum 3072-bit modulus"},
		{md("algorithmName", "ffdhe3072"), Approved, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "DH"), Unverified, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "RSA", "keyLength", "3072"), Approved, "RSA 3K"},
		{md("algorithmFamily", "RSA", "keyLength", "4096"), Approved, "RSA 3K"},
		{md("algorithmFamily", "RSA", "keyLength", "2048"), Disallowed, "2K for legacy support"},
		{md("algorithmFamily", "RSA"), Unverified, "RSA 3K"},
		{md("algorithmName", "ML-KEM-1024"), Approved, "ML-KEM-1024"},
		{md("algorithmName", "ML-KEM-768"), Disallowed, "not approved in CNSA 2.0"},
		{md("algorithmFamily", "ML-KEM"), Unverified, "ML-KEM-1024"},
		{md("algorithmName", "ML-DSA-87"), Approved, "ML-DSA-87"},
		{md("algorithmName", "ML-DSA-65"), Disallowed, "not approved in CNSA 2.0"},
		{md("algorithmName", "LMS"), Approved, "LMS and XMSS"},
		{md("algorithmName", "SLH-DSA"), Disallowed, "not approved in CNSA 2.0"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "SecP384r1MLKEM1024"), Approved, "RFC 10024"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "X25519MLKEM768"), Disallowed, "not approved in CNSA 2.0"},
		{md("algorithmName", "SM2"), Disallowed, "other than P-384 or P-521"},
		{md("algorithmName", "ElGamal"), Disallowed, "not approved in CNSA 2.0 or CNSA 1.0"},
		{md("algorithmFamily", "AES", "algorithmName", "AES-128-GCM"), "", ""},
	})
}

// CNSA 2.0: CNSSP 15 (March 2025) as reproduced in PP-26-4956 Appendix
// Table I, and the PP-22-1338 timing.
func TestProfileCNSA2(t *testing.T) {
	checkProfile(t, "cnsa-2.0", []profileCase{
		{md("algorithmName", "ML-KEM-512"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmName", "ML-KEM-768"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmName", "ML-KEM-1024"), Approved, "ML-KEM-1024 for all classification levels"},
		{md("algorithmName", "MLKEM1024"), Approved, "ML-KEM-1024 for all classification levels"},
		{md("algorithmFamily", "ML-KEM", "algorithmParameterSetIdentifier", "1024"), Approved, "ML-KEM-1024"},
		{md("algorithmFamily", "ML-KEM"), Unverified, "ML-KEM-1024"},
		{md("algorithmName", "ML-DSA-44"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmName", "ML-DSA-65"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmName", "ML-DSA-87"), Approved, "ML-DSA-87 for all classification levels"},
		{md("algorithmName", "HashML-DSA-87-SHA512"), Approved, "ML-DSA-87 for all classification levels"},
		{md("algorithmName", "HashML-DSA-44-SHA512"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmFamily", "ML-DSA"), Unverified, "ML-DSA-87"},
		{md("algorithmName", "XMSS"), Approved, "LMS and XMSS"},
		{md("algorithmName", "SLH-DSA-SHA2-128s"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmName", "FrodoKEM"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "SecP384r1MLKEM1024"), Unverified, "hybrid solutions may be allowed or required"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "X25519MLKEM768"), Disallowed, "ML-KEM-1024 and ML-DSA-87"},
		{md("algorithmFamily", "RSA", "keyLength", "4096"), Deprecated, "exclusively use CNSA 2.0 by 2030"},
		{md("algorithmFamily", "ECDH", "algorithmName", "secp384r1"), Deprecated, "exclusively use CNSA 2.0 by 2030"},
		{md("algorithmFamily", "AES", "algorithmName", "AES-256-GCM"), "", ""},
	})
}

// CNSA 1.0: CNSSP 15 (October 2016) as reproduced in PP-26-4956 Appendix Table II.
func TestProfileCNSA1(t *testing.T) {
	checkProfile(t, "cnsa-1.0", []profileCase{
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-P-256-SHA-256"), Disallowed, "P-384 only"},
		{md("algorithmFamily", "ECDH", "algorithmName", "secp384r1"), Approved, "use Curve P-384"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-521"), Disallowed, "P-384 only"},
		{md("materialAlgorithm", "EC", "materialCurve", "P-384"), Unverified, "does not say which use"},
		{md("algorithmFamily", "ECDSA"), Unverified, "use Curve P-384"},
		{md("algorithmFamily", "DH", "algorithmName", "modp3072"), Approved, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "DH", "algorithmName", "DH14"), Disallowed, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "RSA", "keyLength", "3072"), Approved, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "RSA", "keyLength", "2048"), Disallowed, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "RSA"), Unverified, "minimum 3072-bit modulus"},
		{md("algorithmFamily", "EdDSA", "algorithmName", "Ed448"), Disallowed, "ECDH, ECDSA, DH and RSA"},
		{md("algorithmFamily", "DSA"), Disallowed, "ECDH, ECDSA, DH and RSA"},
		{md("algorithmName", "ML-KEM-1024"), "", ""},
	})
}

// NIST IR 8547 (October 2026) Tables 2 to 5 and Sec. 4.1.2.
func TestProfileNISTIR8547(t *testing.T) {
	checkProfile(t, "nist-ir-8547", []profileCase{
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-256"), Deprecated, "Table 2: ECDSA"},
		{md("algorithmFamily", "ECDSA"), Unverified, "Table 2: ECDSA"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-192"), "", ""},
		{md("algorithmFamily", "EdDSA", "algorithmName", "Ed25519"), Deprecated, "Table 2: EdDSA"},
		{md("algorithmFamily", "RSA", "keyLength", "4096"), Deprecated, "Tables 2 and 4: RSA"},
		{md("algorithmFamily", "RSA", "keyLength", "1024"), "", ""},
		{md("algorithmFamily", "RSA"), Unverified, "Tables 2 and 4: RSA"},
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519"), Deprecated, "Sec. 4.1.2"},
		{md("algorithmFamily", "ECDH", "algorithmName", "secp384r1"), Deprecated, "Table 4: elliptic curve DH"},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe2048"), Deprecated, "Table 4: finite field DH"},
		{md("algorithmFamily", "DH"), Unverified, "Table 4: finite field DH"},
		{md("algorithmName", "ECMQV", "ellipticCurve", "P-384"), Deprecated, "Table 4"},
		{md("algorithmName", "ML-KEM-512"), Approved, "Table 5"},
		{md("algorithmFamily", "ML-KEM"), Approved, "Table 5"},
		{md("algorithmName", "ML-DSA-44"), Approved, "Table 3"},
		{md("algorithmName", "SLH-DSA"), Approved, "Table 3"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "SecP256r1MLKEM768"), Approved, "Sec. 3.2.1"},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "X25519MLKEM768"), "", ""},
		{md("algorithmFamily", "DSA"), "", ""},
		{md("algorithmName", "secp256k1"), "", ""},
	})
}

// NIST SP 800-131A Rev. 3 initial public draft, Tables 1, 3, 5, 6 and 12, Sec. 8.
func TestProfileNISTSP800131A(t *testing.T) {
	checkProfile(t, "nist-sp800-131a-r3", []profileCase{
		{md("algorithmName", "3DES"), Disallowed, "Table 1: TDEA"},
		{md("algorithmFamily", "SHA-1"), Deprecated, "Table 12"},
		{md("algorithmFamily", "DSA"), Disallowed, "Table 3: DSA"},
		{md("algorithmFamily", "EdDSA", "algorithmName", "Ed25519"), Approved, "Table 3: EdDSA"},
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-P-256-SHA-256"), Approved, "Table 3: ECDSA"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "secg/secp256k1"), Approved, "Sec. 6 lists secp256k1"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/K-233"), Deprecated, "224 <= len(n) < 256"},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "nist/K-233"), Disallowed, "outside SP 800-186"},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "secg/secp256k1"), Approved, "Table 5"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-224"), Deprecated, "224 <= len(n) < 256"},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "nist/P-224"), Deprecated, "112-bit curves"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-192"), Disallowed, "below 112 bits"},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "prime239v1"), Disallowed, "outside SP 800-186"},
		{md("algorithmName", "ECDHE-ECDSA-AES256-GCM-SHA384"), Unverified, "Table 5"},
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519"), Disallowed, "outside SP 800-186"},
		{md("algorithmFamily", "ECDSA"), Unverified, "Table 3: ECDSA"},
		{md("algorithmFamily", "RSA", "keyLength", "3072"), Approved, "len(n) >= 3072"},
		{md("algorithmFamily", "RSA", "keyLength", "2048"), Deprecated, "acceptable through 2030"},
		{md("algorithmFamily", "RSA", "keyLength", "1024"), Disallowed, "below 112 bits"},
		{md("algorithmFamily", "RSA"), Unverified, "len(n) >= 3072"},
		{md("algorithmName", "RSA-OAEP-256"), Unverified, "len(n) >= 3072"},
		{md("algorithmName", "RSA-OAEP-512"), Unverified, "len(n) >= 3072"},
		{md("algorithmName", "RSA-1_5"), Unverified, "len(n) >= 3072"},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe4096"), Approved, "X = 3072 to 8192"},
		{md("algorithmFamily", "DH", "algorithmName", "diffie-hellman-group14-sha256"), Deprecated, "MODP-2048"},
		{md("algorithmFamily", "DH", "algorithmName", "DH2"), Disallowed, "below 112 bits"},
		{md("algorithmName", "ML-KEM-768"), Approved, "Sec. 8"},
		{md("algorithmName", "ML-DSA-65"), Approved, "Table 3"},
		{md("algorithmName", "HashML-DSA-44-SHA512"), Approved, "Table 3"},
	})
}

// For a key of 112 bits or more, the quantum schedule nist-ir-8547 gives is
// the one pqc_status's deadlines carry, family for family.
func TestNISTIR8547MatchesFamilyDeadlines(t *testing.T) {
	for _, f := range Families() {
		d, dated := f.Deadline(SourceNISTIR8547)
		p256, _ := ResolveCurve("P-256")
		v, judged := verdictOf(Assess(Asset{Family: f, Curve: p256, KeyBits: 3072}), "nist-ir-8547")
		if dated != (judged && v.Outcome == Deprecated) {
			t.Errorf("%s: NIST IR 8547 deadline %v, profile verdict %+v", f.Name, dated, v)
			continue
		}
		if dated && (v.DeprecatedAfter.Year() != d.DeprecatedAfter || v.DisallowedAfter.Year() != d.DisallowedAfter) {
			t.Errorf("%s: profile dates %v/%v, deadline %d/%d", f.Name, v.DeprecatedAfter, v.DisallowedAfter, d.DeprecatedAfter, d.DisallowedAfter)
		}
	}
}

// Every profile is complete and cites its source.
func TestProfilesAreCited(t *testing.T) {
	ids := make([]string, 0, len(Profiles()))
	for _, p := range Profiles() {
		ids = append(ids, p.ID)
		if p.Issuer == "" || p.Title == "" || !strings.HasPrefix(p.Citation, "https://") || p.Effective.IsZero() {
			t.Errorf("profile %+v is incomplete", p)
		}
	}
	want := []string{"nsa-pp-26-4956", "cnsa-2.0", "cnsa-1.0", "nist-ir-8547", "nist-sp800-131a-r3", "nist-transitions"}
	if !slices.Equal(ids, want) {
		t.Errorf("profiles %v, want %v", ids, want)
	}
}

// A verdict carries dates only when it is deprecated, and missing facts only
// when it is unverified.
func TestVerdictShape(t *testing.T) {
	for _, f := range Families() {
		for _, v := range Assess(Asset{Family: f}) {
			dated := !v.DeprecatedAfter.IsZero() || !v.DisallowedAfter.IsZero()
			if dated != (v.Outcome == Deprecated) || (len(v.Missing) > 0) != (v.Outcome == Unverified) || v.Clause == "" {
				t.Errorf("%s: malformed verdict %+v", f.Name, v)
			}
		}
	}
}

// An asset with no known family gets no verdict at all.
func TestAssessUnknownFamily(t *testing.T) {
	if vs := Assess(Asset{Name: "HPKE", Curve: Curve{Name: "nist/P-384", Class: Weierstrass}}); vs != nil {
		t.Errorf("Assess on an unknown family = %v", vs)
	}
	if _, ok := AssetFromMetadata(map[string]string{"algorithmFamily": "HPKE"}); ok {
		t.Error("AssetFromMetadata classified HPKE")
	}
}

// A new list is data only: a profile parsed from YAML judges assets with no
// Go change.
func TestANewProfileIsDataOnly(t *testing.T) {
	ps, err := parseProfiles([]byte(`profiles:
  - id: rsa-4096-only
    issuer: "Example"
    title: "RSA under 4096 bits is disallowed"
    citation: "https://example.org/list"
    citation_kind: secondary
    effective: 2026-12-03
    rules:
      - families: [RSA]
        min_key_bits: 4096
        outcome: approved
        clause: "4096 or more"
      - families: [RSA]
        outcome: disallowed
        clause: "under 4096"
`), mustLoad())
	if err != nil {
		t.Fatal(err)
	}
	for bits, want := range map[string]Outcome{"2048": Disallowed, "3072": Disallowed, "4096": Approved, "": Unverified} {
		a, _ := AssetFromMetadata(map[string]string{"algorithmFamily": "RSA", "keyLength": bits})
		if v, ok := ps[0].assess(&a); !ok || v.Outcome != want {
			t.Errorf("RSA %q bits = %s, %v; want %s", bits, v.Outcome, ok, want)
		}
	}
}

// Loading rejects every profile a list edit could get wrong.
func TestProfilesRejectBadYAML(t *testing.T) {
	head := "profiles:\n  - id: p\n    issuer: I\n    title: T\n    citation: https://example.org\n    citation_kind: primary\n    effective: 2026-01-01\n    rules:\n"
	for name, rules := range map[string]string{
		"unknown key":           "      - {families: [RSA], outcome: approved, clause: c, note: x}\n",
		"unknown family":        "      - {families: [RSAX], outcome: approved, clause: c}\n",
		"alias, not family":     "      - {families: [RSA-PSS], outcome: approved, clause: c}\n",
		"unknown curve":         "      - {families: [ECDSA], curves: [nist/P-999], outcome: approved, clause: c}\n",
		"curve alias":           "      - {families: [ECDSA], curves: [secp384r1], outcome: approved, clause: c}\n",
		"unknown group":         "      - {families: [DH], dh_groups: [ffdhe1234], outcome: approved, clause: c}\n",
		"bad status":            "      - {statuses: [unassessed], outcome: approved, clause: c}\n",
		"no family":             "      - {outcome: approved, clause: c}\n",
		"unverified, no facts":  "      - {families: [RSA], outcome: unverified, clause: c}\n",
		"facts, not unverified": "      - {families: [RSA], outcome: disallowed, missing: [use_case], clause: c}\n",
		"unknown fact":          "      - {families: [RSA], outcome: unverified, missing: [mood], clause: c}\n",
		"deprecated, no date":   "      - {families: [RSA], outcome: deprecated, clause: c}\n",
		"approved with a date":  "      - {families: [RSA], outcome: approved, disallowed_after: 2030-12-31, clause: c}\n",
		"dates out of order":    "      - {families: [RSA], outcome: deprecated, deprecated_after: 2035-12-31, disallowed_after: 2030-12-31, clause: c}\n",
		"no clause":             "      - {families: [RSA], outcome: approved}\n",
		"zero parameter":        "      - {families: [ML-KEM], parameters: [0], outcome: approved, clause: c}\n",
		"shadowed rule":         "      - {families: [RSA, DSA], outcome: disallowed, clause: c}\n      - {families: [RSA], min_key_bits: 3072, outcome: approved, clause: c}\n",
		"shadowed by status":    "      - {statuses: [vulnerable], outcome: disallowed, clause: c}\n      - {families: [ECDSA], outcome: approved, clause: c}\n",
	} {
		if _, err := parseProfiles([]byte(head+rules), mustLoad()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, doc := range map[string]string{
		"duplicate id":             head + "      - {families: [RSA], outcome: approved, clause: c}\n" + strings.Replace(head, "profiles:\n", "", 1) + "      - {families: [RSA], outcome: approved, clause: c}\n",
		"http citation":            strings.Replace(head, "https://", "http://", 1) + "      - {families: [RSA], outcome: approved, clause: c}\n",
		"bad kind":                 strings.Replace(head, "primary", "tertiary", 1) + "      - {families: [RSA], outcome: approved, clause: c}\n",
		"no effective":             strings.Replace(head, "    effective: 2026-01-01\n", "", 1) + "      - {families: [RSA], outcome: approved, clause: c}\n",
		"no rules":                 head,
		"superseded by no profile": strings.Replace(head, "    effective:", "    superseded_by: nowhere\n    effective:", 1) + "      - {families: [RSA], outcome: approved, clause: c}\n",
	} {
		if _, err := parseProfiles([]byte(doc), mustLoad()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseProfiles([]byte(head+"      - {families: [RSA], outcome: approved, clause: c}\n"), mustLoad()); err != nil {
		t.Errorf("the valid baseline is rejected: %v", err)
	}
}

// Dates come through as calendar days in UTC.
func TestVerdictDates(t *testing.T) {
	a, _ := AssetFromMetadata(map[string]string{"algorithmFamily": "RSA", "keyLength": "2048"})
	v, _ := verdictOf(Assess(a), "nist-ir-8547")
	want := time.Date(2030, 12, 31, 0, 0, 0, 0, time.UTC)
	if !v.DeprecatedAfter.Equal(want) {
		t.Errorf("DeprecatedAfter = %v, want %v", v.DeprecatedAfter, want)
	}
}

// A rule can name DH groups; an asset without a known group is unverified.
func TestDHGroupRule(t *testing.T) {
	ps, err := parseProfiles([]byte(`profiles:
  - id: no-rfc5114
    issuer: "Example"
    title: "RFC 5114 groups are disallowed"
    citation: "https://example.org/list"
    citation_kind: secondary
    effective: 2026-12-03
    rules:
      - families: [DH]
        dh_groups: [rfc5114-1024-160, rfc5114-2048-224, rfc5114-2048-256]
        outcome: disallowed
        clause: "groups 22-24"
      - families: [DH]
        outcome: approved
        clause: "other groups"
`), mustLoad())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Outcome{"DH23": Disallowed, "ffdhe2048": Approved, "DH-2048": Unverified} {
		a, _ := AssetFromMetadata(map[string]string{"algorithmFamily": "DH", "algorithmName": name})
		if v, ok := ps[0].assess(&a); !ok || v.Outcome != want {
			t.Errorf("%s = %s, %v; want %s", name, v.Outcome, ok, want)
		}
	}
}

// AssetFromMetadata reads each fact from the field that carries it.
func TestAssetFromMetadata(t *testing.T) {
	for _, tc := range []struct {
		metadata map[string]string
		want     Asset
	}{
		// The parameter set of ECDSA-SHA384 is the hash size, never a curve or key size.
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-SHA384", "algorithmParameterSetIdentifier", "384"), Asset{Name: "ECDSA-SHA384"}},
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519", "algorithmParameterSetIdentifier", "255"), Asset{Name: "X25519", Curve: Curve{Name: "other/Curve25519"}}},
		{md("algorithmFamily", "ECDSA", "algorithmName", "SHA256withECDSA", "ellipticCurve", "secp256r1"), Asset{Name: "SHA256withECDSA", Curve: Curve{Name: "nist/P-256"}}},
		// A scanned key names its curve in materialCurve; ellipticCurve still wins.
		{md("assetType", "related-crypto-material", "materialAlgorithm", "EC", "materialCurve", "P-384"), Asset{Curve: Curve{Name: "nist/P-384"}}},
		{md("materialAlgorithm", "EC", "materialCurve", "prime239v1"), Asset{Curve: Curve{Name: "x962/prime239v1"}}},
		// Two fields that state different curves state no curve.
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-521", "materialCurve", "P-384"), Asset{}},
		{md("algorithmFamily", "ML-KEM", "algorithmParameterSetIdentifier", "768"), Asset{Parameter: 768}},
		{md("algorithmName", "ML-DSA-87"), Asset{Name: "ML-DSA-87", Parameter: 87}},
		// A number in an RSA name is no key size: the 256 in RSA-OAEP-256 is the hash.
		{md("algorithmName", "RSA-2048"), Asset{Name: "RSA-2048", Parameter: 2048}},
		{md("algorithmName", "RSA-OAEP-256"), Asset{Name: "RSA-OAEP-256", Parameter: 256}},
		{md("materialType", "key", "materialAlgorithm", "RSA", "materialSize", "1024"), Asset{KeyBits: 1024}},
		{md("algorithmFamily", "RSA", "keyLength", "4096"), Asset{KeyBits: 4096}},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe3072"), Asset{Name: "ffdhe3072", DHGroup: DHGroup{Name: "ffdhe3072"}, KeyBits: 3072}},
		{md("algorithmName", "ffdhe3072"), Asset{Family: Family{Name: "DH"}, Name: "ffdhe3072", DHGroup: DHGroup{Name: "ffdhe3072"}, KeyBits: 3072}},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "X25519MLKEM768", "classicalAlgorithm", "X25519"), Asset{Name: "X25519MLKEM768", Curve: Curve{Name: "other/Curve25519"}, Classical: Family{Name: "ECDH"}}},
	} {
		a, ok := AssetFromMetadata(tc.metadata)
		if tc.want.Family.Name != "" && a.Family.Name != tc.want.Family.Name {
			t.Errorf("AssetFromMetadata(%v) family = %q; want %q", tc.metadata, a.Family.Name, tc.want.Family.Name)
		}
		if !ok || a.Name != tc.want.Name || a.Curve.Name != tc.want.Curve.Name || a.DHGroup.Name != tc.want.DHGroup.Name ||
			a.Parameter != tc.want.Parameter || a.KeyBits != tc.want.KeyBits || a.Classical.Name != tc.want.Classical.Name {
			t.Errorf("AssetFromMetadata(%v) = %+v; want %+v", tc.metadata, a, tc.want)
		}
	}
}
