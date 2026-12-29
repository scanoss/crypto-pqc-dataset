// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
	"testing"
)

// tlsSuiteFinding is a TLS finding as producers report a cipher suite.
func tlsSuiteFinding(suite string) map[string]string {
	return md("assetType", "protocol", "protocolType", "tls", "protocolCipherSuites", suite, "algorithmName", suite)
}

// tlsCase is one finding, its PQC verdict, and its classical status with the
// family or component that decided it and the facts it lacks.
type tlsCase struct {
	metadata  map[string]string
	pqcFamily string
	pqc       Status
	classical ClassicalStatus
	decidedBy string
	missing   []Fact
}

func checkTLS(t *testing.T, cases []tlsCase) {
	t.Helper()
	for _, tc := range cases {
		f, ok := Classify(tc.metadata)
		pqc := f.PQCStatus
		if !ok {
			pqc = Unassessed
		}
		if pqc != tc.pqc || f.Name != tc.pqcFamily {
			t.Errorf("Classify(%v) = %s %s; want %s %s", tc.metadata, f.Name, pqc, tc.pqcFamily, tc.pqc)
		}
		a, _ := ClassifyClassical(tc.metadata)
		decidedBy := a.Family
		if a.Status != tc.classical || decidedBy != tc.decidedBy || !slices.Equal(a.Missing, tc.missing) {
			t.Errorf("ClassifyClassical(%v) = %s %q %v (%s); want %s %q %v", tc.metadata, a.Status, decidedBy, a.Missing, a.Reason, tc.classical, tc.decidedBy, tc.missing)
		}
		if (a.Status == ClassicalBroken || a.Status == ClassicalDeprecated) && len(a.Citations) == 0 {
			t.Errorf("ClassifyClassical(%v): %s without a citation", tc.metadata, a.Status)
		}
	}
}

// A cipher suite is judged through its components: a quantum-vulnerable key exchange or
// authentication makes it vulnerable, and the classical status is its worst component's.
func TestTLSCipherSuites(t *testing.T) {
	checkTLS(t, []tlsCase{
		// TLS 1.3 suites: the key exchange is negotiated apart from the suite.
		{tlsSuiteFinding("TLS_AES_256_GCM_SHA384"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{tlsSuiteFinding("TLS_CHACHA20_POLY1305_SHA256"), "", Unassessed, ClassicalAcceptable, "ChaCha20", nil},
		// The curve and the RSA key size are negotiated, never in the name.
		{tlsSuiteFinding("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		{tlsSuiteFinding("ECDHE-RSA-AES128-GCM-SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		{tlsSuiteFinding("ECDHE-ECDSA-AES256-GCM-SHA384"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve}},
		{tlsSuiteFinding("DHE-RSA-AES256-GCM-SHA384"), "DH", Vulnerable, ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		// One key size beside two public-key algorithms states neither's.
		{md("protocolCipherSuites", "DHE-RSA-AES256-GCM-SHA384", "keyLength", "2048"), "DH", Vulnerable, ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		// The suite's SHA is HMAC-SHA1: keyed, so deprecated rather than broken.
		// Missing lists what the other components lack, on a broken suite too.
		{tlsSuiteFinding("TLS_RSA_WITH_3DES_EDE_CBC_SHA"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("AES256-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "SHA-1", []Fact{FactKeyBits}},
		{tlsSuiteFinding("DES-CBC3-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RC4-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		// A pre-shared key is no public-key algorithm.
		{tlsSuiteFinding("PSK-AES128-CBC-SHA"), "AES", NotApplicable, ClassicalDeprecated, "SHA-1", nil},
		{tlsSuiteFinding("TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
		// SSLv2-era OpenSSL names are RSA key transport too.
		{tlsSuiteFinding("RC2-CBC-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC2", []Fact{FactKeyBits}},
		{tlsSuiteFinding("DES-CBC3-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RC4-64-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{tlsSuiteFinding("IDEA-CBC-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "IDEA", []Fact{FactKeyBits}},
		{tlsSuiteFinding("AES128-CCM8"), "RSA", Vulnerable, ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		// SRP spells the cipher size apart.
		{tlsSuiteFinding("SRP-AES-256-CBC-SHA"), "SRP", Vulnerable, ClassicalDeprecated, "SHA-1", nil},
		// An IANA name needs no TLS context.
		{md("algorithmName", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve}},
	})
}

// OpenSSL cipher-string keywords and other names that are no single suite
// stay unassessed.
func TestTLSCipherStringKeywordsStayUnassessed(t *testing.T) {
	for _, name := range []string{"HIGH", "!aNULL", "DEFAULT", "@SECLEVEL=2", "@STRENGTH", "ALL:!COMPLEMENTOFDEFAULT", "MEDIUM", "LOW", "aNULL", "-kRSA", "AESGCM", "TLS_FALLBACK_SCSV", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"} {
		m := tlsSuiteFinding(name)
		if f, ok := Classify(m); ok {
			t.Errorf("Classify(%q) = %s %s; want unassessed", name, f.Name, f.PQCStatus)
		}
		if a, ok := ClassifyClassical(m); ok || a.Status != ClassicalUnassessed {
			t.Errorf("ClassifyClassical(%q) = %s, %v; want unassessed", name, a.Status, ok)
		}
	}
}

// The hyphen form is read as a suite only in a TLS finding and with OpenSSL's own spellings;
// outside TLS the name keeps its compound reading.
func TestTLSOpenSSLFormNeedsATLSFinding(t *testing.T) {
	for name, want := range map[string]string{"AES256-SHA": "AES", "AES-256-GCM": "AES", "pbkdf2-sha-256": "PBKDF2"} {
		if f, _ := Classify(md("algorithmName", name)); f.Name != want {
			t.Errorf("Classify(%q) outside TLS = %s; want %s", name, f.Name, want)
		}
	}
	for _, name := range []string{"AES-256-GCM", "AES-CBC-SHA256", "pbkdf2-sha-256", "AES-128-CBC-HMAC-SHA256", "SHA256-RSA", "Serpent-CBC-SHA256", "AES128-SHA-384", "CHACHA20POLY1305-SHA-384"} {
		if readsSuite(name) {
			t.Errorf("%q in a TLS finding was read as a cipher suite", name)
		}
	}
}

// ChaCha20 suites carry ChaCha20's own reason, not the AES text.
func TestTLSChaCha20Reason(t *testing.T) {
	a, _ := ClassifyClassical(tlsSuiteFinding("TLS_CHACHA20_POLY1305_SHA256"))
	if !strings.Contains(a.Reason, "ChaCha") || strings.Contains(a.Reason, "AES") {
		t.Errorf("reason %q", a.Reason)
	}
}

// Signature names keep their compound reading; their classical status needs
// the key size or curve, which the name does not state.
func TestTLSSignatureAlgorithmNames(t *testing.T) {
	checkTLS(t, []tlsCase{
		{md("assetType", "algorithm", "algorithmPrimitive", "signature", "algorithmName", "SHA256-RSA"), "RSA", Vulnerable, ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		{md("assetType", "algorithm", "algorithmPrimitive", "signature", "algorithmName", "SHA256-RSA", "keyLength", "2048"), "RSA", Vulnerable, ClassicalAcceptable, "RSA", nil},
		{md("assetType", "algorithm", "algorithmPrimitive", "signature", "algorithmName", "ECDSA-SHA256"), "ECDSA", Vulnerable, ClassicalUnassessed, "ECDSA", []Fact{FactCurve}},
	})
}

// Loading rejects a tls.yaml an edit could get wrong.
func TestTLSRejectsBadYAML(t *testing.T) {
	base := "cipher_suites:\n  prefixes: [TLS]\n  endings: [SHA]\n  protocol_types: [tls]\n  default_key_exchange: RSA\n"
	for name, doc := range map[string]string{
		"unknown key":       base + "  color: red\n",
		"unknown family":    base + "  words:\n    - {spelling: X, families: [RSAX]}\n",
		"alias, not family": base + "  words:\n    - {spelling: X, families: [ECDHE]}\n",
		"word twice":        base + "  words:\n    - {spelling: X}\n    - {spelling: x}\n",
		"unknown default":   strings.Replace(base, "RSA", "RSAX", 1),
		"no prefixes":       strings.Replace(base, "[TLS]", "[]", 1),
		"two documents":     base + "---\n" + base,
	} {
		if _, err := parseTLS([]byte(doc), mustLoad()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseTLS([]byte(base), mustLoad()); err != nil {
		t.Errorf("the valid baseline is rejected: %v", err)
	}
}

func TestChaCha20AloneIsNoOpenSSLSuite(t *testing.T) {
	for _, name := range []string{"CHACHA20-POLY1305", "AES-256-CBC-SHA256", "3DES-SHA256"} {
		if readsSuite(name) {
			t.Errorf("%s: read as a suite", name)
		}
	}
	if !readsSuite("ECDHE-RSA-CHACHA20-POLY1305") {
		t.Error("ECDHE-RSA-CHACHA20-POLY1305: not read")
	}
}

// Every field counts: the worst part decides, and an unknown word beside
// parts better than unassessed leaves the finding unassessed.
func TestTLSEveryFieldCounts(t *testing.T) {
	for _, m := range []map[string]string{
		md("algorithmName", "ffdhe2048", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"),
		md("algorithmName", "ffdhe2048", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256", "algorithmPrimitive", "key-agree"),
		md("algorithmName", "ffdhe2048", "protocolType", "tls", "protocolCipherSuites", "ECDHE-RSA-AES128-GCM-SHA256"),
	} {
		if f, ok := Classify(m); !ok || f.Name != "DH" {
			t.Errorf("Classify(%v) = %s, %v; want DH", m, f.Name, ok)
		}
		if a, ok := AssetFromMetadata(m); !ok || a.Family.Name != "DH" || len(Assess(a)) != len(Profiles()) {
			t.Errorf("AssetFromMetadata(%v) = %s, %v; want a DH asset judged by every profile", m, a.Family.Name, ok)
		}
	}
	checkTLS(t, []tlsCase{
		{md("algorithmName", "GREASE", "protocolType", "tls", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{md("algorithmName", "SomeUnknownCipher", "protocolType", "tls", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{md("algorithmName", "TLS_AES_128_GCM_SHA256", "signatureAlgorithm", "SomeUnknownSig"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		// A TLS group is a key exchange, also one with no family spelling.
		{md("algorithmName", "brainpoolP256r1tls13", "protocolType", "tls", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalAcceptable, "ECDH", nil},
		{md("protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		// A post-quantum group never hides an RSA key-transport suite.
		{md("protocolType", "tls", "algorithmName", "ML-KEM-768", "protocolCipherSuites", "TLS_RSA_WITH_AES_128_CBC_SHA"), "RSA", Vulnerable, ClassicalDeprecated, "SHA-1", []Fact{FactKeyBits}},
		{md("protocolType", "tls", "algorithmName", "ML-KEM-768", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "ML-KEM", Safe, ClassicalAcceptable, "ML-KEM", nil},
	})
}

// The worst suite decides on both axes: a TLS 1.3 suite in algorithmName never
// hides a suite in the cipher list.
func TestTLSClassicalJudgesEverySuite(t *testing.T) {
	tls := func(name, suites string) map[string]string {
		return md("protocolType", "tls", "algorithmName", name, "protocolCipherSuites", suites)
	}
	checkTLS(t, []tlsCase{
		{tls("TLS_AES_128_GCM_SHA256", "RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{tls("ECDHE-RSA-AES128-GCM-SHA256", "RC4-SHA"), "ECDH", Vulnerable, ClassicalBroken, "RC4", []Fact{FactCurve, FactKeyBits}},
	})
}

// Each live entry of a cipher list is read; an entry that is no whole suite
// selects suites it does not name, so it never reads better than unassessed.
func TestTLSClassicalReadsEveryCipherListEntry(t *testing.T) {
	aes := func(suites string) map[string]string {
		return md("protocolType", "tls", "algorithmName", "AES-128-GCM", "protocolCipherSuites", suites)
	}
	checkTLS(t, []tlsCase{
		{aes("ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA"), "ECDH", Vulnerable, ClassicalBroken, "RC4", []Fact{FactCurve, FactKeyBits}},
		{aes("RC4-SHA, TLS_AES_128_GCM_SHA256"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{aes("ECDHE-RSA-AES128-GCM-SHA256:HIGH"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits, FactIdentity}},
		{aes("HIGH"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{aes("!aNULL:HIGH:RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactIdentity, FactKeyBits}},
		{aes("RC4"), "", Unassessed, ClassicalBroken, "RC4", []Fact{FactIdentity}},
		{aes("ECDHE"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactIdentity}},
	})
}

// readsSuite reports whether a TLS finding's algorithmName is read as one suite.
func readsSuite(name string) bool {
	parts := readTLS(md("algorithmName", name, "protocolType", "tls"))
	if len(parts) != 1 {
		return false
	}
	_, ok := parts[0].reading.(suiteReading)
	return ok
}

// The PQC readings the README describes: a suite is as good as its worst component, and a
// TLS 1.3 suite or a lone cipher is unassessed unless another entry states the key exchange.
func TestTLSSuitePQCRows(t *testing.T) {
	for _, c := range []struct {
		m      map[string]string
		family string
		status Status
	}{
		{md("algorithmName", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "ECDH", Vulnerable},
		{md("protocolType", "tls", "algorithmName", "ECDHE-RSA-AES128-GCM-SHA256"), "ECDH", Vulnerable},
		{md("protocolType", "tls", "algorithmName", "AES128-SHA"), "RSA", Vulnerable},
		{md("protocolType", "tls", "algorithmName", "PSK-AES128-CBC-SHA"), "AES", NotApplicable},
		{md("algorithmName", "TLS_AES_256_GCM_SHA384"), "", Unassessed},
		{md("protocolType", "tls", "algorithmName", "AES-128-GCM"), "", Unassessed},
		{md("protocolType", "tls", "algorithmName", "X25519", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "ECDH", Vulnerable},
		{md("protocolType", "tls", "algorithmName", "AES-128-GCM", "protocolCipherSuites", "PSK-AES128-CBC-SHA"), "AES", NotApplicable},
		{md("protocolType", "tls", "algorithmName", "AES-128-GCM", "protocolCipherSuites", "ECDHE-RSA-AES128-SHA:RC4-SHA"), "ECDH", Vulnerable},
	} {
		f, ok := Classify(c.m)
		status := Unassessed
		if ok {
			status = f.PQCStatus
		}
		if f.Name != c.family || status != c.status {
			t.Errorf("Classify(%v) = %q %s; want %q %s", c.m, f.Name, status, c.family, c.status)
		}
		if a, assessed := AssetFromMetadata(c.m); assessed != ok || a.Family.Name != c.family {
			t.Errorf("AssetFromMetadata(%v) = %q %v; want %q %v", c.m, a.Family.Name, assessed, c.family, ok)
		}
	}
}

// A size, version or padding beside a named algorithm is no unknown word, so
// it adds no identity to Missing; a word that spells nothing still does.
func TestTLSParameterWordsAreKnown(t *testing.T) {
	tls := func(name string) map[string]string { return md("protocolType", "tls", "algorithmName", name) }
	checkTLS(t, []tlsCase{
		{tls("DES-56-ECB"), "", Unassessed, ClassicalBroken, "DES", nil},
		{tls("RC2-40"), "", Unassessed, ClassicalBroken, "RC2", nil},
		{tls("RC4-128"), "", Unassessed, ClassicalBroken, "RC4", nil},
		{tls("RSA-PKCS1-SHA-1"), "RSA", Vulnerable, ClassicalBroken, "SHA-1", []Fact{FactKeyBits}},
		{tls("RSA-PKCS1-v1.5-SHA-1"), "RSA", Vulnerable, ClassicalBroken, "SHA-1", []Fact{FactKeyBits}},
		{tls("Blowfish-LE"), "", Unassessed, ClassicalDeprecated, "Blowfish", []Fact{FactIdentity}},
	})
}

// A result read from a cipher suite says so, also when another entry decided
// the classical status.
func TestTLSReasonNamesTheCipherSuite(t *testing.T) {
	aes := func(suites string) map[string]string {
		return md("protocolType", "tls", "algorithmName", "AES-128-GCM", "protocolCipherSuites", suites)
	}
	for _, tc := range []struct {
		suites string
		want   []string
	}{
		{"ECDHE-RSA-AES128-GCM-SHA256", []string{"(from the cipher suite ECDHE-RSA-AES128-GCM-SHA256)"}},
		{"ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA", []string{"(from the cipher suite RC4-SHA)", "the PQC family ECDH is from the cipher suite ECDHE-RSA-AES128-GCM-SHA256"}},
		{"ECDHE", []string{"(from the cipher list entry ECDHE)"}},
	} {
		a, _ := ClassifyClassical(aes(tc.suites))
		for _, w := range tc.want {
			if !strings.Contains(a.Reason, w) {
				t.Errorf("%s: reason %q lacks %q", tc.suites, a.Reason, w)
			}
		}
	}
	if a, _ := ClassifyClassical(tlsSuiteFinding("ECDHE-RSA-AES128-GCM-SHA256")); strings.Contains(a.Reason, "cipher suite") {
		t.Errorf("a suite named as the algorithm: reason %q names it again", a.Reason)
	}
}

// A TLS 1.3 suite names no key exchange: alone it is unassessed to PQC, and a group, a key
// exchange or a suite that states one decides.
func TestTLS13SuiteNamesNoKeyExchange(t *testing.T) {
	tls := func(name, suites string) map[string]string {
		return md("protocolType", "tls", "algorithmName", name, "protocolCipherSuites", suites)
	}
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "protocolCipherSuites", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{tls("ML-DSA-65", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "ML-DSA", nil},
		{tls("X25519", "TLS_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalAcceptable, "ECDH", nil},
		{tls("X25519MLKEM768", "TLS_AES_128_GCM_SHA256"), "X25519MLKEM768", Hybrid, ClassicalAcceptable, "X25519MLKEM768", nil},
		{tls("ML-KEM-768", "TLS_AES_128_GCM_SHA256"), "ML-KEM", Safe, ClassicalAcceptable, "ML-KEM", nil},
		{tls("TLS_PSK_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
	})
}

// A signature or certificate algorithm is another asset: the finding's key
// size and curve are not its own.
func TestTLSOtherAssetHasNoFactsOfThisOne(t *testing.T) {
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "algorithmFamily", "RSA", "keyLength", "2048", "signatureAlgorithm", "SHA256withRSA"), "RSA", Vulnerable, ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
		{md("protocolType", "tls", "algorithmFamily", "RSA", "keyLength", "2048"), "RSA", Vulnerable, ClassicalAcceptable, "RSA", nil},
	})
}

// Fixed results for single entries, written out by hand so they do not
// depend on the reader they check.
func TestTLSSingleEntryResults(t *testing.T) {
	suites := func(v string) map[string]string { return md("protocolType", "tls", "protocolCipherSuites", v) }
	checkTLS(t, []tlsCase{
		{suites("TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{suites("RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{suites("AES128-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "SHA-1", []Fact{FactKeyBits}},
	})
}

// A cipher or hash alone names no key exchange, as a TLS 1.3 suite does not:
// PQC is unassessed unless another entry states one, such as a PSK suite.
func TestTLSCipherOrHashAloneNamesNoKeyExchange(t *testing.T) {
	tls := func(kv ...string) map[string]string { return md(append([]string{"protocolType", "tls"}, kv...)...) }
	checkTLS(t, []tlsCase{
		{tls("algorithmName", "AES-128-GCM"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{tls("algorithmName", "ChaCha20-Poly1305"), "", Unassessed, ClassicalAcceptable, "ChaCha20", nil},
		{tls("protocolCipherSuites", "TLS_CHACHA20_POLY1305_SHA256"), "", Unassessed, ClassicalAcceptable, "ChaCha20", nil},
		{tls("algorithmName", "SHA-256"), "", Unassessed, ClassicalAcceptable, "SHA-2", nil},
		{tls("algorithmName", "HMAC-SHA256"), "", Unassessed, ClassicalAcceptable, "HMAC", nil},
		{tls("algorithmName", "AES-128-GCM", "protocolCipherSuites", "TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
		{tls("algorithmName", "AES-128-GCM", "protocolCipherSuites", "ECDHE-RSA-AES128-GCM-SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
	})
}
