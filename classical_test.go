// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
	"testing"
)

// classicalCase is one finding, the classical status it gets, the family
// that decides it, and the facts it is missing.
type classicalCase struct {
	metadata map[string]string
	want     ClassicalStatus
	family   string
	missing  []Fact
}

func checkClassical(t *testing.T, cases []classicalCase) {
	t.Helper()
	for _, tc := range cases {
		a, ok := ClassifyClassical(tc.metadata)
		switch {
		case !ok:
			t.Errorf("%v: not classified", tc.metadata)
		case a.Status != tc.want || a.Family != tc.family || !slices.Equal(a.Missing, tc.missing):
			t.Errorf("%v = %s %s %v (%s); want %s %s %v", tc.metadata, a.Status, a.Family, a.Missing, a.Reason, tc.want, tc.family, tc.missing)
		case a.DatasetVersion != Version():
			t.Errorf("%v: dataset version %q", tc.metadata, a.DatasetVersion)
		}
	}
}

// Hashes: MD2, MD4, MD5 and SHA-1 are broken where collision resistance
// matters, which a bare hash or a signature name is read as; HMAC and key
// derivation with SHA-1 or MD5 are deprecated.
func TestClassicalHashes(t *testing.T) {
	checkClassical(t, []classicalCase{
		{md("algorithmFamily", "MD2"), ClassicalBroken, "MD2", nil},
		{md("algorithmFamily", "MD4"), ClassicalBroken, "MD4", nil},
		{md("algorithmFamily", "MD5"), ClassicalBroken, "MD5", nil},
		{md("algorithmFamily", "MD5", "algorithmPrimitive", "hash"), ClassicalBroken, "MD5", nil},
		{md("algorithmFamily", "RSA", "algorithmName", "MD5withRSA", "keyLength", "4096"), ClassicalBroken, "MD5", nil},
		{md("algorithmName", "HmacMD5"), ClassicalDeprecated, "MD5", nil},
		{md("algorithmName", "HMAC-MD5"), ClassicalDeprecated, "MD5", nil},
		{md("algorithmFamily", "SHA-1"), ClassicalBroken, "SHA-1", nil},
		{md("algorithmName", "SHA"), ClassicalBroken, "SHA-1", nil},
		{md("algorithmFamily", "SHA-1", "algorithmPrimitive", "signature"), ClassicalBroken, "SHA-1", nil},
		{md("algorithmFamily", "RSA", "algorithmName", "SHA1withRSA", "keyLength", "2048"), ClassicalBroken, "SHA-1", nil},
		{md("algorithmFamily", "ECDSA", "algorithmName", "SHA1withECDSA", "ellipticCurve", "P-256"), ClassicalBroken, "SHA-1", nil},
		{md("algorithmName", "HMAC-SHA1"), ClassicalDeprecated, "SHA-1", nil},
		{md("algorithmName", "HmacSHA1"), ClassicalDeprecated, "SHA-1", nil},
		{md("algorithmName", "PBKDF2WithHmacSHA1"), ClassicalDeprecated, "SHA-1", nil},
		{md("algorithmFamily", "SHA-1", "algorithmPrimitive", "mac"), ClassicalDeprecated, "SHA-1", nil},
		{md("algorithmFamily", "SHA-1", "algorithmPrimitive", "kdf"), ClassicalDeprecated, "SHA-1", nil},
		{md("algorithmName", "SHA-256"), ClassicalAcceptable, "SHA-2", nil},
		{md("algorithmName", "HmacSHA256"), ClassicalAcceptable, "HMAC", nil},
		{md("algorithmName", "SHA3-512"), ClassicalAcceptable, "SHA-3", nil},
	})
}

// Ciphers: DES, RC4 and RC2 are broken; TDEA, the other 64-bit block
// ciphers, Skipjack and ECB mode are deprecated.
func TestClassicalCiphers(t *testing.T) {
	checkClassical(t, []classicalCase{
		{md("algorithmFamily", "DES"), ClassicalBroken, "DES", nil},
		{md("algorithmName", "DES-CBC"), ClassicalBroken, "DES", nil},
		{md("algorithmFamily", "RC4"), ClassicalBroken, "RC4", nil},
		{md("algorithmName", "ARCFOUR"), ClassicalBroken, "RC4", nil},
		{md("algorithmFamily", "RC2"), ClassicalBroken, "RC2", nil},
		{md("algorithmFamily", "3DES"), ClassicalDeprecated, "3DES", nil},
		{md("algorithmName", "DESede/CBC/PKCS5Padding"), ClassicalDeprecated, "3DES", nil},
		{md("algorithmName", "TDEA"), ClassicalDeprecated, "3DES", nil},
		{md("algorithmName", "DES-EDE3-CBC"), ClassicalDeprecated, "3DES", nil},
		{md("algorithmFamily", "Blowfish"), ClassicalDeprecated, "Blowfish", nil},
		{md("algorithmFamily", "IDEA"), ClassicalDeprecated, "IDEA", nil},
		{md("algorithmFamily", "CAST5"), ClassicalDeprecated, "CAST5", nil},
		{md("algorithmFamily", "Skipjack"), ClassicalDeprecated, "Skipjack", nil},
		{md("algorithmName", "AES/ECB/PKCS5Padding"), ClassicalDeprecated, "AES", nil},
		{md("algorithmFamily", "AES", "algorithmMode", "ecb"), ClassicalDeprecated, "AES", nil},
		{md("algorithmFamily", "AES", "algorithmMode", "gcm"), ClassicalAcceptable, "AES", nil},
		{md("algorithmName", "AES-128-GCM"), ClassicalAcceptable, "AES", nil},
		{md("algorithmName", "AES-256-CBC"), ClassicalAcceptable, "AES", nil},
		// A mode the finding does not state is never assumed.
		{md("algorithmFamily", "AES"), ClassicalAcceptable, "AES", nil},
		{md("algorithmName", "ChaCha20-Poly1305"), ClassicalAcceptable, "ChaCha20", nil},
	})
}

// Public-key algorithms are judged by key size or curve, never guessed: a
// finding without the fact is unassessed and says which fact it lacks.
func TestClassicalPublicKey(t *testing.T) {
	checkClassical(t, []classicalCase{
		{md("algorithmFamily", "RSA", "keyLength", "1024"), ClassicalDeprecated, "RSA", nil},
		{md("materialAlgorithm", "RSA", "materialSize", "1536"), ClassicalDeprecated, "RSA", nil},
		{md("algorithmFamily", "RSA", "keyLength", "2048"), ClassicalAcceptable, "RSA", nil},
		{md("algorithmFamily", "RSA", "keyLength", "4096"), ClassicalAcceptable, "RSA", nil},
		{md("algorithmFamily", "RSA"), ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		// The number in a name is never a key size (the 256 in RSA-OAEP-256 is the hash).
		{md("algorithmName", "RSA-2048"), ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		{md("algorithmName", "RSA-2048", "keyLength", "1024"), ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		{md("algorithmFamily", "DSA", "keyLength", "1024"), ClassicalDeprecated, "DSA", nil},
		{md("algorithmFamily", "DSA", "keyLength", "3072"), ClassicalDeprecated, "DSA", nil},
		{md("algorithmFamily", "DSA"), ClassicalDeprecated, "DSA", nil},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe2048"), ClassicalAcceptable, "DH", nil},
		{md("algorithmFamily", "DH", "algorithmName", "diffie-hellman-group14-sha256"), ClassicalAcceptable, "DH", nil},
		{md("algorithmFamily", "DH", "algorithmName", "DH2"), ClassicalDeprecated, "DH", nil},
		{md("algorithmFamily", "DH", "algorithmName", "diffie-hellman-group1-sha1"), ClassicalDeprecated, "DH", nil},
		{md("algorithmFamily", "DH", "keyLength", "1024"), ClassicalDeprecated, "DH", nil},
		{md("algorithmFamily", "DH"), ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-192"), ClassicalDeprecated, "ECDSA", nil},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "prime192v2"), ClassicalDeprecated, "ECDH", nil},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-224"), ClassicalAcceptable, "ECDSA", nil},
		// secp160r1 is weaker than P-192; the binary and X9.62 curves count by field size.
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "secp160r1"), ClassicalDeprecated, "ECDSA", nil},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "sect163k1"), ClassicalDeprecated, "ECDH", nil},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "c2pnb208w1"), ClassicalDeprecated, "ECDSA", nil},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "sect239k1"), ClassicalAcceptable, "ECDSA", nil},
		{md("algorithmFamily", "EC", "materialCurve", "brainpoolP192r1"), ClassicalDeprecated, "EC", nil},
		{md("algorithmName", "brainpoolP160r1"), ClassicalDeprecated, "Brainpool", nil},
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-P-256-SHA-256"), ClassicalAcceptable, "ECDSA", nil},
		{md("algorithmFamily", "ECDSA"), ClassicalUnassessed, "ECDSA", []Fact{FactCurve}},
		// algorithmParameterSetIdentifier is the hash size on ECDSA-SHA384, never a curve.
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-SHA384", "algorithmParameterSetIdentifier", "384"), ClassicalUnassessed, "ECDSA", []Fact{FactCurve}},
		// Two curve fields that disagree state no curve.
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-192", "materialCurve", "P-384"), ClassicalUnassessed, "ECDSA", []Fact{FactCurve}},
		{md("materialAlgorithm", "EC", "materialCurve", "P-384"), ClassicalAcceptable, "EC", nil},
		{md("algorithmName", "X25519"), ClassicalAcceptable, "ECDH", nil},
		{md("algorithmName", "DH19"), ClassicalAcceptable, "ECDH", nil},
		{md("algorithmName", "secp256k1"), ClassicalAcceptable, "secp256k1", nil},
		{md("algorithmName", "brainpoolP256r1"), ClassicalAcceptable, "Brainpool", nil},
		{md("algorithmFamily", "EdDSA", "algorithmName", "Ed25519"), ClassicalAcceptable, "EdDSA", nil},
		{md("algorithmName", "ECDHE-ECDSA-AES256-GCM-SHA384"), ClassicalUnassessed, "ECDH", []Fact{FactCurve}},
	})
}

// Post-quantum algorithms and hybrids, certificates, compound names and words
// the dataset does not know.
func TestClassicalCompoundsAndFallbacks(t *testing.T) {
	checkClassical(t, []classicalCase{
		{md("algorithmName", "ML-KEM-768"), ClassicalAcceptable, "ML-KEM", nil},
		{md("algorithmName", "ML-DSA-65"), ClassicalAcceptable, "ML-DSA", nil},
		{md("algorithmFamily", "ML-KEM", "algorithmName", "X25519MLKEM768"), ClassicalAcceptable, "X25519MLKEM768", nil},
		{md("algorithmName", "Kyber768-X25519"), ClassicalAcceptable, "ML-KEM", nil},
		// A certificate's signature algorithm is read when the own names spell nothing.
		{md("assetType", "certificate", "certificateAlgorithm", "sha1WithRSAEncryption"), ClassicalBroken, "SHA-1", []Fact{FactKeyBits}},
		{md("assetType", "certificate", "signatureAlgorithm", "md5WithRSAEncryption"), ClassicalBroken, "MD5", []Fact{FactKeyBits}},
		{md("assetType", "certificate", "signatureAlgorithm", "SHA256withECDSA"), ClassicalUnassessed, "ECDSA", []Fact{FactCurve}},
		// The own names come first, as in Classify.
		{md("algorithmName", "ML-DSA-65", "certificateAlgorithm", "md5WithRSAEncryption"), ClassicalAcceptable, "ML-DSA", nil},
		// A deprecated part is a fact; an unjudged one only may be worse, and Missing says so.
		{md("algorithmName", "3DES-RSA"), ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{md("algorithmName", "TLS_RSA_WITH_RC4_128_MD5"), ClassicalBroken, "RC4", []Fact{FactIdentity, FactKeyBits}},
		// A word that spells no algorithm keeps the finding from being acceptable.
		{md("algorithmName", "RSA-FOO", "keyLength", "4096"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{md("algorithmFamily", "AES", "algorithmName", "A\u200bES"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		// A family no rule names is unassessed, with nothing missing.
		{md("algorithmName", "Paillier"), ClassicalUnassessed, "Paillier", nil},
	})
}

// A stem that a suffixed word makes another family's name is not read on its
// own: "SHA-256d" is a SHA-256 variant, never SHA-1.
func TestClassicalSuffixedNameIsNotItsStem(t *testing.T) {
	sha2 := func(name string) map[string]string {
		return md("algorithmFamily", "SHA-2", "algorithmName", name, "algorithmParameterSetIdentifier", "256",
			"algorithmPrimitive", "hash", "assetType", "algorithm")
	}
	checkClassical(t, []classicalCase{
		{sha2("SHA-256d"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{sha2("sha-256d"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{sha2("SHA_256D"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{sha2("SHA-512d"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{sha2("SHA-3d"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{sha2("SHA256d"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		{md("algorithmFamily", "RSA", "algorithmName", "SHA-256dwithRSA", "keyLength", "4096"), ClassicalUnassessed, "", []Fact{FactIdentity}},
		// The digits keep their own family, and a plain number is unchanged.
		{sha2("SHA-1d"), ClassicalBroken, "SHA-1", []Fact{FactIdentity}},
		{md("algorithmFamily", "DES", "algorithmName", "DES-56bit"), ClassicalBroken, "DES", []Fact{FactIdentity}},
		// A joined name that does not start with the stem is another family, not its variant.
		{md("algorithmFamily", "Fortuna", "algorithmName", "DES-3d"), ClassicalBroken, "DES", []Fact{FactIdentity}},
		{md("algorithmName", "DH2-1d"), ClassicalDeprecated, "DH", []Fact{FactIdentity}},
		{md("algorithmName", "SHA-256"), ClassicalAcceptable, "SHA-2", nil},
	})
}

// ClassifyClassical reports false exactly when Classify does, and still
// carries unassessed and the dataset version.
func TestClassifyClassicalUnknown(t *testing.T) {
	for _, metadata := range []map[string]string{
		md("algorithmFamily", "HPKE"), md("algorithmName", "ffdhe2048"), md("assetType", "protocol"), {},
	} {
		a, ok := ClassifyClassical(metadata)
		if ok || a.Status != ClassicalUnassessed || a.DatasetVersion != Version() || a.Family != "" || len(a.Citations) != 0 {
			t.Errorf("%v = %+v, %v; want unassessed, false", metadata, a, ok)
		}
	}
}

// The citations a caller gets are its own copy.
func TestClassicalCitationsAreCopies(t *testing.T) {
	a, _ := ClassifyClassical(md("algorithmFamily", "MD5"))
	a.Citations[0].Document = "changed"
	if b, _ := ClassifyClassical(md("algorithmFamily", "MD5")); b.Citations[0].Document == "changed" {
		t.Error("changing a returned citation changed the dataset")
	}
}

// classicalUnreviewed are the families no classical rule names yet, so they
// are unassessed: no source was verified for them, or their strength depends
// on a parameter the rules do not model. A new family must get a rule or a
// line here.
var classicalUnreviewed = map[string]string{
	"3GPP-XOR":        "a 3GPP test algorithm; no source reviewed",
	"A5/1":            "no source reviewed",
	"A5/2":            "no source reviewed",
	"BLS":             "pairing security depends on the curve; not modeled",
	"CAST6":           "no source reviewed",
	"CMEA":            "no source reviewed",
	"ElGamal":         "finite-field or elliptic-curve, size not modeled",
	"Fortuna":         "no source reviewed",
	"GOST R 34.11-94": "no source reviewed",
	"HC":              "no source reviewed",
	"IKE-PRF":         "its strength is its hash's; no source reviewed",
	"J-PAKE":          "group not modeled",
	"Kuznyechik":      "no source reviewed",
	"MILENAGE":        "no source reviewed",
	"NewHope":         "a withdrawn NIST candidate; no source reviewed",
	"OPAQUE":          "group not modeled",
	"Pairing":         "pairing security depends on the curve; not modeled",
	"Paillier":        "modulus size not modeled",
	"RABBIT":          "no source reviewed",
	"RC5":             "variable block and key size; not modeled",
	"RC6":             "no source reviewed",
	"RIPEMD-160":      "80-bit collision resistance; no source reviewed",
	"Rabin":           "modulus size not modeled",
	"SABER":           "a withdrawn NIST candidate; no source reviewed",
	"SM9":             "pairing security depends on the curve; not modeled",
	"SNOW3G":          "no source reviewed",
	"SPAKE2":          "group not modeled",
	"SPAKE2PLUS":      "group not modeled",
	"SRP":             "group not modeled",
	"SipHash":         "a short-output PRF; no source reviewed",
	"TUAK":            "no source reviewed",
	"UMAC":            "no source reviewed",
	"Whirlpool":       "no source reviewed",
	"X3DH":            "its curve is its ECDH's; not modeled",
	"Yarrow":          "no source reviewed",
	"ZUC":             "no source reviewed",
	"zkSNARK":         "pairing security depends on the curve; not modeled",
}

// Every family has a classical rule or is listed as unreviewed, and only
// then: a new family cannot silently become unassessed.
func TestEveryFamilyIsClassicallyReviewed(t *testing.T) {
	named := map[string]bool{}
	for _, r := range mustClassical().Rules {
		for _, f := range r.Families {
			named[f] = true
		}
	}
	for _, f := range Families() {
		_, listed := classicalUnreviewed[f.Name]
		if named[f.Name] == listed {
			t.Errorf("%s: has a classical rule %v, listed as unreviewed %v; want exactly one", f.Name, named[f.Name], listed)
		}
	}
	for name := range classicalUnreviewed {
		if !isFamilyName(mustLoad(), name) {
			t.Errorf("%s is listed as unreviewed but is no family", name)
		}
	}
}

// Every broken or deprecated rule cites a document, with an https link, and
// the vocabulary is closed.
func TestClassicalRulesAreCited(t *testing.T) {
	for i, r := range mustClassical().Rules {
		if !storedClassical[r.Status] {
			t.Errorf("rule %d: status %q", i+1, r.Status)
		}
		if r.Status != ClassicalAcceptable && len(r.citations) == 0 {
			t.Errorf("rule %d (%v, %s) cites nothing", i+1, r.Families, r.Status)
		}
		for _, c := range r.citations {
			if c.Document == "" || !strings.HasPrefix(c.URL, "https://") {
				t.Errorf("rule %d: incomplete citation %+v", i+1, c)
			}
		}
	}
}

// A family whose rules need a key size or a curve is unassessed, missing
// that fact, when the finding names only the family.
func TestClassicalNeverGuessesAFact(t *testing.T) {
	for _, r := range mustClassical().Rules {
		var fact Fact
		switch {
		case r.MinKeyBits > 0:
			fact = FactKeyBits
		case r.MinCurveBits > 0:
			fact = FactCurve
		default:
			continue
		}
		for _, family := range r.Families {
			a, ok := ClassifyClassical(map[string]string{"algorithmFamily": family})
			if !ok || a.Status != ClassicalUnassessed || !slices.Equal(a.Missing, []Fact{fact}) {
				t.Errorf("%s alone = %s %v, %v; want unassessed missing %s", family, a.Status, a.Missing, ok, fact)
			}
		}
	}
}

// A new rule is data only.
func TestClassicalANewRuleIsDataOnly(t *testing.T) {
	cl, err := parseClassical([]byte(`sources:
  s: {document: "Example list", url: "https://example.org/list"}
keyed_families: [HMAC]
rules:
  - families: [RSA]
    min_key_bits: 4096
    status: acceptable
    reason: "4096 or more"
  - families: [RSA]
    status: broken
    reason: "under 4096"
    citations: [{source: s, section: "Sec. 1"}]
`), mustLoad())
	if err != nil {
		t.Fatal(err)
	}
	for bits, want := range map[string]ClassicalStatus{"2048": ClassicalBroken, "4096": ClassicalAcceptable, "": ClassicalUnassessed} {
		a, _ := AssetFromMetadata(map[string]string{"algorithmFamily": "RSA", "keyLength": bits})
		parts := algorithmParts(map[string]string{"algorithmFamily": "RSA"}, cl)
		v := cl.judge(&parts[0], &classicalFacts{asset: a})
		if v.status != want {
			t.Errorf("RSA %q bits = %s; want %s", bits, v.status, want)
		}
		if want == ClassicalBroken && (len(v.citations) != 1 || v.citations[0].Section != "Sec. 1" || v.citations[0].URL != "https://example.org/list") {
			t.Errorf("citations %+v", v.citations)
		}
	}
}

// Loading rejects every classical rule an edit could get wrong.
func TestClassicalRejectsBadYAML(t *testing.T) {
	head := "sources:\n  s: {document: D, url: \"https://example.org\"}\nrules:\n"
	ok := "  - {families: [MD5], status: broken, reason: r, citations: [{source: s}]}\n"
	for name, doc := range map[string]string{
		"unknown key":       head + "  - {families: [MD5], status: broken, reason: r, citations: [{source: s}], note: x}\n",
		"unknown family":    head + "  - {families: [MD55], status: broken, reason: r, citations: [{source: s}]}\n",
		"alias, not family": head + "  - {families: [ARCFOUR], status: broken, reason: r, citations: [{source: s}]}\n",
		"stored unassessed": head + ok + "  - {families: [MD4], status: unassessed, reason: r}\n",
		"unknown status":    head + "  - {families: [MD5], status: weak, reason: r, citations: [{source: s}]}\n",
		"no citation":       head + ok + "  - {families: [MD4], status: deprecated, reason: r}\n",
		"unknown source":    head + "  - {families: [MD5], status: broken, reason: r, citations: [{source: t}]}\n",
		"no reason":         head + "  - {families: [MD5], status: broken, citations: [{source: s}]}\n",
		"no family":         head + ok + "  - {status: acceptable, reason: r}\n",
		"unknown mode":      head + ok + "  - {families: [AES], modes: [ECBX], status: acceptable, reason: r}\n",
		"negative bits":     head + ok + "  - {families: [RSA], min_key_bits: -1, status: acceptable, reason: r}\n",
		"shadowed rule":     head + ok + "  - {families: [MD5], keyed: true, status: acceptable, reason: r}\n",
		"unused source":     strings.Replace(head, "rules:\n", "  u: {document: U, url: \"https://example.org/u\"}\nrules:\n", 1) + ok,
		"http source":       strings.Replace(head, "https://", "http://", 1) + ok,
		"source, no doc":    strings.Replace(head, "document: D, ", "", 1) + ok,
		"unknown keyed":     "keyed_families: [HMACX]\n" + head + ok,
		"two documents":     head + ok + "---\n" + head + ok,
	} {
		if _, err := parseClassical([]byte(doc), mustLoad()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseClassical([]byte(head+ok), mustLoad()); err != nil {
		t.Errorf("the valid baseline is rejected: %v", err)
	}
}
