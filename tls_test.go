// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
	"testing"
)

// tlsProtocolFinding is a TLS finding as producers report a protocol version.
func tlsProtocolFinding(name, version string) map[string]string {
	return md("assetType", "protocol", "protocolType", "tls", "protocolVersion", version, "algorithmName", name)
}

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
		decidedBy := a.Family + a.Component
		if a.Status != tc.classical || decidedBy != tc.decidedBy || !slices.Equal(a.Missing, tc.missing) {
			t.Errorf("ClassifyClassical(%v) = %s %q %v (%s); want %s %q %v", tc.metadata, a.Status, decidedBy, a.Missing, a.Reason, tc.classical, tc.decidedBy, tc.missing)
		}
		if (a.Status == ClassicalBroken || a.Status == ClassicalDeprecated) && len(a.Citations) == 0 {
			t.Errorf("ClassifyClassical(%v): %s without a citation", tc.metadata, a.Status)
		}
	}
}

// A protocol version names no key exchange, so alone it is unassessed to PQC; SSL is broken,
// TLS 1.0 and 1.1 deprecated, TLS 1.2 and 1.3 acceptable.
func TestTLSProtocolVersions(t *testing.T) {
	checkTLS(t, []tlsCase{
		{tlsProtocolFinding("TLSv1", "1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{tlsProtocolFinding("TLSv1.1", "1.1"), "", Unassessed, ClassicalDeprecated, "TLS 1.1", nil},
		{tlsProtocolFinding("TLSv1.2", "1.2"), "", Unassessed, ClassicalAcceptable, "TLS 1.2", nil},
		{tlsProtocolFinding("TLSv1.3", "1.3"), "", Unassessed, ClassicalAcceptable, "TLS 1.3", nil},
		{md("assetType", "protocol", "protocolType", "ssl", "protocolVersion", "3.0", "algorithmName", "SSLv3"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("algorithmName", "SSLv2"), "", Unassessed, ClassicalBroken, "SSL 2.0", nil},
		// protocolType and protocolVersion alone spell the version.
		{md("protocolType", "tls", "protocolVersion", "1.1"), "", Unassessed, ClassicalDeprecated, "TLS 1.1", nil},
		{md("algorithmName", "VersionTLS13"), "", Unassessed, ClassicalAcceptable, "TLS 1.3", nil},
	})
	if _, ok := ClassifyClassical(md("protocolVersion", "1.2")); ok {
		t.Error("a bare version number with no protocol type was read as a TLS version")
	}
	if _, ok := ClassifyClassical(md("algorithmName", "SSLv23")); ok {
		t.Error("SSLv23, OpenSSL's any-version method, was read as a protocol version")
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
		{tlsSuiteFinding("NULL-SHA256"), "RSA", Vulnerable, ClassicalBroken, "null-cipher", []Fact{FactKeyBits}},
		// A tie between broken components goes to the first in the name.
		{tlsSuiteFinding("EXP-RC4-MD5"), "RSA", Vulnerable, ClassicalBroken, "export", []Fact{FactKeyBits}},
		{tlsSuiteFinding("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"), "RSA", Vulnerable, ClassicalBroken, "export", []Fact{FactKeyBits}},
		{tlsSuiteFinding("TLS_RSA_WITH_NULL_SHA"), "RSA", Vulnerable, ClassicalBroken, "null-cipher", []Fact{FactKeyBits}},
		// A pre-shared key is no public-key algorithm.
		{tlsSuiteFinding("PSK-AES128-CBC-SHA"), "AES", NotApplicable, ClassicalDeprecated, "SHA-1", nil},
		{tlsSuiteFinding("TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
		// An anonymous suite authenticates no peer.
		{tlsSuiteFinding("TLS_DH_anon_WITH_AES_128_CBC_SHA"), "DH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactKeyBits}},
		{tlsSuiteFinding("TLS_ECDH_anon_WITH_AES_256_CBC_SHA"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactCurve}},
		{tlsSuiteFinding("ADH-AES256-GCM-SHA384"), "DH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactKeyBits}},
		{tlsSuiteFinding("AECDH-AES128-SHA"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactCurve}},
		// SSLv2-era OpenSSL names are RSA key transport too.
		{tlsSuiteFinding("RC2-CBC-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC2", []Fact{FactKeyBits}},
		{tlsSuiteFinding("DES-CBC3-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RC4-64-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{tlsSuiteFinding("IDEA-CBC-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "IDEA", []Fact{FactKeyBits}},
		{tlsSuiteFinding("EXP-RC2-CBC-MD5"), "RSA", Vulnerable, ClassicalBroken, "export", []Fact{FactKeyBits}},
		// Static RSA key exchange has no forward secrecy; RSA_PSK is RSA key transport too.
		{tlsSuiteFinding("AES128-CCM8"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits}},
		{tlsSuiteFinding("AES128-GCM-SHA256"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits}},
		{tlsSuiteFinding("TLS_RSA_WITH_AES_128_GCM_SHA256"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits}},
		{tlsSuiteFinding("TLS_RSA_PSK_WITH_AES_256_GCM_SHA384"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RSA-PSK-AES256-GCM-SHA384"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits}},
		// Ephemeral or static (EC)DH with RSA authentication is no RSA key transport.
		{tlsSuiteFinding("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		{tlsSuiteFinding("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"), "DH", Vulnerable, ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		// SRP spells the cipher size apart.
		{tlsSuiteFinding("SRP-AES-256-CBC-SHA"), "SRP", Vulnerable, ClassicalDeprecated, "SHA-1", nil},
		// A protocol version beside the suite is judged too.
		{md("protocolType", "tls", "protocolVersion", "1.0", "protocolCipherSuites", "ECDHE-ECDSA-AES256-GCM-SHA384", "ellipticCurve", "P-256"), "ECDH", Vulnerable, ClassicalDeprecated, "TLS 1.0", []Fact{FactCurve}},
		// An IANA name needs no TLS context.
		{md("algorithmName", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve}},
	})
}

// OpenSSL cipher-string keywords and other names that are no single suite
// stay unassessed.
func TestTLSCipherStringKeywordsStayUnassessed(t *testing.T) {
	for _, name := range []string{"HIGH", "!aNULL", "DEFAULT", "@SECLEVEL=2", "@STRENGTH", "ALL:!COMPLEMENTOFDEFAULT", "MEDIUM", "LOW", "COMPLEMENTOFDEFAULT", "-kRSA", "AESGCM", "TLS_FALLBACK_SCSV", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"} {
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

// Export suites cite the attacks that break them, not only the BCP.
func TestTLSExportCitesTheAttacks(t *testing.T) {
	a, _ := ClassifyClassical(tlsSuiteFinding("EXP-RC4-MD5"))
	docs := make([]string, 0, len(a.Citations))
	for _, c := range a.Citations {
		docs = append(docs, c.Document)
	}
	all := strings.Join(docs, "|")
	for _, want := range []string{"CVE-2015-0204", "CVE-2015-4000", "RFC 9325"} {
		if !strings.Contains(all, want) {
			t.Errorf("export citations %q lack %s", all, want)
		}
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

// Every protocol and marker in tls.yaml has a classical rule, or is listed
// here with why not.
func TestEveryTLSComponentIsClassicallyReviewed(t *testing.T) {
	unreviewed := map[string]string{}
	named := map[string]bool{}
	for _, r := range mustClassical().Rules {
		for _, n := range append(slices.Clone(r.Protocols), r.Markers...) {
			named[n] = true
		}
	}
	tls := mustTLS()
	all := slices.Clone(tls.protocolNames)
	for m := range tls.markers {
		all = append(all, m)
	}
	for _, n := range all {
		if _, listed := unreviewed[n]; named[n] == listed {
			t.Errorf("%s: has a classical rule %v, listed as unreviewed %v; want exactly one", n, named[n], listed)
		}
	}
}

// Loading rejects a tls.yaml an edit could get wrong.
func TestTLSRejectsBadYAML(t *testing.T) {
	base := "cipher_suites:\n  prefixes: [TLS]\n  endings: [SHA]\n  protocol_types: [tls]\n  default_key_exchange: RSA\n  markers: [m]\n"
	for name, doc := range map[string]string{
		"unknown key":         base + "  color: red\n",
		"unknown family":      base + "  words:\n    - {spelling: X, families: [RSAX]}\n",
		"alias, not family":   base + "  words:\n    - {spelling: X, families: [ECDHE]}\n",
		"unknown marker":      base + "  words:\n    - {spelling: X, markers: [n]}\n",
		"unknown transport":   base + "  key_transport_marker: n\n",
		"word twice":          base + "  words:\n    - {spelling: X}\n    - {spelling: x}\n",
		"unknown default":     strings.Replace(base, "RSA", "RSAX", 1),
		"no prefixes":         strings.Replace(base, "[TLS]", "[]", 1),
		"one spelling, two":   base + "protocols:\n  - {name: A, spellings: [v1]}\n  - {name: B, spellings: [V1]}\n",
		"protocol, no spells": base + "protocols:\n  - {name: A}\n",
		"two documents":       base + "---\n" + base,
	} {
		if _, err := parseTLS([]byte(doc), mustLoad()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseTLS([]byte(base), mustLoad()); err != nil {
		t.Errorf("the valid baseline is rejected: %v", err)
	}
	head := "sources:\n  s: {document: D, url: \"https://example.org\"}\nrules:\n"
	for name, doc := range map[string]string{
		"unknown protocol":     head + "  - {protocols: [TLS 9.9], status: broken, reason: r, citations: [{source: s}]}\n",
		"unknown marker":       head + "  - {markers: [nope], status: broken, reason: r, citations: [{source: s}]}\n",
		"family and protocol":  head + "  - {families: [MD5], protocols: [TLS 1.0], status: broken, reason: r, citations: [{source: s}]}\n",
		"protocol, conditions": head + "  - {protocols: [TLS 1.0], min_key_bits: 2048, status: broken, reason: r, citations: [{source: s}]}\n",
	} {
		if _, err := parseClassical([]byte(doc), mustLoad()); err == nil {
			t.Errorf("classical %s: accepted", name)
		}
	}
}

func TestSwitchedOffNamesGiveNothing(t *testing.T) {
	for _, md := range []map[string]string{
		{"algorithmName": "!SSLv3", "protocolType": "tls"},
		{"algorithmName": "-TLSv1", "protocolType": "tls"},
		{"protocolVersion": "-SSLv3", "protocolType": "tls"},
		{"algorithmName": "!RC4", "protocolType": "tls"},
		{"algorithmName": "!MD5", "protocolType": "ssl"},
		{"protocolCipherSuites": "!RC4-SHA", "protocolType": "tls"},
		{"algorithmName": "-TLSv1"},
		{"protocolVersion": "!SSLv3"},
		{"protocolVersion": "-1.0", "protocolType": "tls"},
	} {
		if f, ok := Classify(md); ok {
			t.Errorf("%v: classified as %s", md, f.Name)
		}
		if a, ok := ClassifyClassical(md); ok {
			t.Errorf("%v: classical %s", md, a.Status)
		}
	}
}

// Outside a TLS finding a leading "!" or "-" is no switch: the name is read as before.
func TestSwitchedOffNamesOutsideTLS(t *testing.T) {
	for _, tc := range []struct {
		metadata map[string]string
		family   string
		status   ClassicalStatus
	}{
		{map[string]string{"algorithmName": "!RC4"}, "RC4", ClassicalBroken},
		{map[string]string{"algorithmName": "!MD5"}, "MD5", ClassicalBroken},
		{map[string]string{"algorithmName": "-RSA"}, "RSA", ClassicalUnassessed},
	} {
		if f, ok := Classify(tc.metadata); !ok || f.Name != tc.family {
			t.Errorf("%v: Classify = %s %v; want %s", tc.metadata, f.Name, ok, tc.family)
		}
		if a, ok := ClassifyClassical(tc.metadata); !ok || a.Status != tc.status {
			t.Errorf("%v: classical %s %v; want %s", tc.metadata, a.Status, ok, tc.status)
		}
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

// A switched-off protocol version or cipher list voids only its own field.
func TestSwitchedOffFieldVoidsOnlyItself(t *testing.T) {
	for _, tc := range []struct{ metadata, same map[string]string }{
		{
			map[string]string{"algorithmName": "AES128-SHA", "protocolType": "tls", "protocolVersion": "-TLSv1"},
			map[string]string{"algorithmName": "AES128-SHA", "protocolType": "tls"},
		},
		{
			map[string]string{"algorithmName": "RSA", "protocolType": "tls", "protocolVersion": "-TLSv1"},
			map[string]string{"algorithmName": "RSA"},
		},
		{
			map[string]string{"algorithmName": "AES128-SHA", "protocolCipherSuites": "-RC4"},
			map[string]string{"algorithmName": "AES128-SHA", "protocolType": "tls"},
		},
		{
			map[string]string{"algorithmName": "TLSv1.3", "protocolType": "tls", "protocolVersion": "-TLSv1"},
			map[string]string{"algorithmName": "TLSv1.3"},
		},
	} {
		f, ok := Classify(tc.metadata)
		want, wantOK := Classify(tc.same)
		if ok != wantOK || f.Name != want.Name {
			t.Errorf("%v: Classify = %s %v; want %s", tc.metadata, f.Name, ok, want.Name)
		}
		a, _ := ClassifyClassical(tc.metadata)
		b, _ := ClassifyClassical(tc.same)
		if a.Status != b.Status || a.Family != b.Family {
			t.Errorf("%v: classical %s %s; want %s %s", tc.metadata, a.Status, a.Family, b.Status, b.Family)
		}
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
		// A switched-off entry is never read as in use.
		{aes("!RC4-SHA:TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{aes("!RC4"), "", Unassessed, ClassicalAcceptable, "AES", nil},
	})
}

func TestFFDHEGroupIsAKeyExchange(t *testing.T) {
	f, ok := Classify(map[string]string{"assetType": "algorithm", "algorithmPrimitive": "key-agree", "algorithmName": "ffdhe2048"})
	if !ok || f.PQCStatus != Vulnerable {
		t.Errorf("ffdhe2048 = %s %v", f.Name, f.PQCStatus)
	}
}

// A protocol version stands for the finding only when it names no algorithm: an unknown or
// unsplit name beside it stays unassessed, and a group beside it decides.
func TestProtocolVersionBesideAName(t *testing.T) {
	for _, name := range []string{"TLS_ECCPWD_WITH_AES_128_GCM_SHA256", "GREASE", "SomeUnknownCipher", "HIGH:!aNULL"} {
		for _, version := range []string{"1.2", "1.3"} {
			md := map[string]string{"algorithmName": name, "protocolType": "tls", "protocolVersion": version}
			if f, ok := Classify(md); ok {
				t.Errorf("%v: classified as %s", md, f.Name)
			}
			if a, ok := AssetFromMetadata(md); ok {
				t.Errorf("%v: asset %s", md, a.Family.Name)
			}
		}
	}
	for _, name := range []string{"ffdhe2048", "brainpoolP256r1tls13"} {
		md := map[string]string{"algorithmName": name, "protocolType": "tls", "protocolVersion": "1.3"}
		f, ok := Classify(md)
		if !ok || f.PQCStatus != Vulnerable {
			t.Errorf("%v: classified as %s %v; want vulnerable", md, f.Name, ok)
		}
		if a, ok := AssetFromMetadata(md); !ok || a.Family.Name != f.Name || len(Assess(a)) == 0 {
			t.Errorf("%v: asset %s %v, %d verdicts; want %s with verdicts", md, a.Family.Name, ok, len(Assess(a)), f.Name)
		}
	}
	for _, md := range []map[string]string{
		{"protocolType": "tls", "protocolVersion": "1.3"},
		{"algorithmName": "TLSv1.3"},
	} {
		if f, ok := Classify(md); ok {
			t.Errorf("%v: %s %s; want unassessed", md, f.Name, f.PQCStatus)
		}
	}
}

// An unknown name beside a protocol version keeps the finding unassessed.
func TestProtocolVersionBesideAnUnknownName(t *testing.T) {
	for _, name := range []string{"SomeUnknownCipher", "HIGH:!aNULL", "GREASE"} {
		for _, version := range []string{"1.2", "1.3"} {
			md := map[string]string{"algorithmName": name, "protocolType": "tls", "protocolVersion": version}
			a, _ := ClassifyClassical(md)
			if a.Status != ClassicalUnassessed || !slices.Contains(a.Missing, FactIdentity) {
				t.Errorf("%v: %s %s missing %v; want unassessed missing identity", md, a.Status, a.Component, a.Missing)
			}
		}
	}
	for _, tc := range []struct {
		version, protocol string
		want              ClassicalStatus
	}{{"1.0", "tls", ClassicalDeprecated}, {"3.0", "ssl", ClassicalBroken}} {
		md := map[string]string{"protocolType": tc.protocol, "protocolVersion": tc.version}
		if a, ok := ClassifyClassical(md); !ok || a.Status != tc.want {
			t.Errorf("%v: %s %v; want %s", md, a.Status, ok, tc.want)
		}
	}
}

// Every field that names an algorithm counts beside a protocol version, so
// none is hidden by it.
func TestProtocolVersionHidesNoField(t *testing.T) {
	version := func(kv ...string) map[string]string {
		return md(append([]string{"protocolType", "tls", "protocolVersion", "1.3"}, kv...)...)
	}
	checkTLS(t, []tlsCase{
		{version("signatureAlgorithm", "SomeUnknownSig"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{version("certificateAlgorithm", "SomeUnknownSig"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{version("protocolCipherSuites", "HIGH:!aNULL"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{version("certificateAlgorithm", "1.3"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{md("algorithmName", "TLSv1.3", "algorithmFamily", "AES"), "", Unassessed, ClassicalAcceptable, "AES", nil},
	})
}

// On a tie a family beats a protocol version, also when Classify gives none.
func TestProtocolVersionTieGoesToTheFamily(t *testing.T) {
	m := md("algorithmName", "ffdhe2048", "protocolType", "tls", "protocolVersion", "1.3")
	dh, _ := ClassifyClassical(md("algorithmName", "ffdhe2048", "algorithmPrimitive", "key-agree"))
	if a, _ := ClassifyClassical(m); a.Status != ClassicalAcceptable || a.Family != "DH" || a.Component != "" || a.Reason != dh.Reason {
		t.Errorf("%v: %s %q %q (%s); want acceptable by DH (%s)", m, a.Status, a.Family, a.Component, a.Reason, dh.Reason)
	}
}

// A cipher list is read as a list even when its first entry is switched off:
// words it cannot read keep it unassessed, never acceptable or not_applicable.
func TestSwitchedOffEntryDoesNotVoidAList(t *testing.T) {
	for _, m := range []map[string]string{
		md("protocolCipherSuites", "!aNULL:!eNULL:EXP-RC4-MD5:RC4-SHA", "protocolType", "tls", "protocolVersion", "1.2"),
		md("protocolCipherSuites", "!aNULL:HIGH:RC4-SHA", "protocolType", "tls", "protocolVersion", "1.2"),
		md("protocolCipherSuites", "!aNULL:HIGH:RC4-SHA"),
		md("protocolCipherSuites", "-ALL:ECDHE-RSA-AES128-GCM-SHA256", "protocolType", "tls", "protocolVersion", "1.3"),
		md("algorithmName", "TLSv1.2", "protocolCipherSuites", "!aNULL:RC4-MD5"),
	} {
		if f, ok := Classify(m); ok && f.PQCStatus == NotApplicable {
			t.Errorf("%v: Classify = %s not_applicable", m, f.Name)
		}
		if a, _ := ClassifyClassical(m); a.Status == ClassicalAcceptable {
			t.Errorf("%v: classical acceptable by %s%s", m, a.Family, a.Component)
		}
	}
}

// A switched-off algorithmName voids only itself: the other fields still decide.
func TestSwitchedOffNameVoidsOnlyItself(t *testing.T) {
	checkTLS(t, []tlsCase{
		{
			md("algorithmName", "!RC4", "algorithmPrimitive", "protocol", "protocolType", "tls", "protocolVersion", "1.0"),
			"", Unassessed, ClassicalDeprecated, "TLS 1.0", nil,
		},
		{
			md("algorithmName", "!RC4", "protocolType", "tls", "protocolCipherSuites", "AES256-SHA"),
			"RSA", Vulnerable, ClassicalDeprecated, "SHA-1",
			[]Fact{FactKeyBits},
		},
	})
}

// Switched-off entries in an algorithmName list are not in use and are skipped,
// as in every other field; the live entries are read.
func TestSwitchedOffEntriesInANameList(t *testing.T) {
	suites := func(name string) map[string]string {
		return md("algorithmName", name, "protocolType", "tls", "protocolCipherSuites", "DES-CBC3-SHA")
	}
	cases := make([]tlsCase, 0, 9)
	cases = append(cases, []tlsCase{
		{md("algorithmName", "!RC4:AES", "protocolType", "tls"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		// TLS 1.2 alone is unassessed to PQC, and the worst part decides.
		{md("algorithmName", "!RC4:AES", "protocolType", "tls", "protocolVersion", "1.2"), "", Unassessed, ClassicalAcceptable, "AES", nil},
	}...)
	for _, name := range []string{"!RC4:AES", "AES:-RC4", "!RC4\tAES", "!RC4:", "!RC4;", "!RC4:!MD5", "!aNULL:!eNULL"} {
		cases = append(cases, tlsCase{suites(name), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}})
	}
	checkTLS(t, cases)
	for _, tc := range cases {
		f, ok := Classify(tc.metadata)
		a, assessed := AssetFromMetadata(tc.metadata)
		if assessed != ok || a.Family.Name != f.Name {
			t.Errorf("AssetFromMetadata(%v) = %s %v; Classify = %s %v", tc.metadata, a.Family.Name, assessed, f.Name, ok)
		}
	}
}

// The key-agreement fallback resolves only the ffdhe groups.
func TestKeyAgreementFallbackIsFFDHEOnly(t *testing.T) {
	for _, name := range []string{"brainpoolP256r1tls13", "curveSM2", "curveSM2MLKEM768"} {
		if f, ok := Classify(md("assetType", "algorithm", "algorithmPrimitive", "key-agree", "algorithmName", name)); ok {
			t.Errorf("%s: classified as %s; want unassessed", name, f.Name)
		}
	}
	for _, name := range []string{"ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"} {
		if f, ok := Classify(md("algorithmPrimitive", "key-agree", "algorithmName", name)); !ok || f.Name != "DH" {
			t.Errorf("%s: %s %v; want DH", name, f.Name, ok)
		}
	}
}

// A suite in the cipher list is judged by all its components and properties,
// beside a TLS 1.3 suite.
func TestTLSClassicalJudgesEverySuiteProperty(t *testing.T) {
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "algorithmName", "TLS_AES_256_GCM_SHA384", "protocolCipherSuites", "TLS_RSA_WITH_NULL_SHA"), "RSA", Vulnerable, ClassicalBroken, "null-cipher", []Fact{FactKeyBits}},
		{md("protocolType", "tls", "algorithmName", "TLS_CHACHA20_POLY1305_SHA256", "protocolCipherSuites", "EXP-RC4-MD5", "protocolVersion", "1.3"), "RSA", Vulnerable, ClassicalBroken, "export", []Fact{FactKeyBits}},
	})
}

// Beside a protocol version, a broken suite in the cipher list still decides; a
// word that is no suite leaves the version's status as a floor, missing identity.
func TestProtocolVersionBesideACipherList(t *testing.T) {
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "algorithmName", "TLSv1", "protocolCipherSuites", "!aNULL:HIGH:RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactIdentity, FactKeyBits}},
		{md("protocolType", "tls", "protocolVersion", "1.0", "protocolCipherSuites", "HIGH"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", []Fact{FactIdentity}},
		{md("protocolType", "tls", "protocolVersion", "1.2", "algorithmName", "!RC4:AES", "protocolCipherSuites", "RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
	})
}

// A protocol version alone: Classify, AssetFromMetadata, Assess and the
// migration ranking agree, and no version is classified.
func TestProtocolVersionAloneAgrees(t *testing.T) {
	for _, name := range []string{"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"} {
		m := md("assetType", "protocol", "algorithmName", name)
		f, ok := Classify(m)
		if ok {
			t.Errorf("%s: Classify = %s; want unassessed", name, f.Name)
		}
		a, assessed := AssetFromMetadata(m)
		if assessed != ok || a.Family.Name != f.Name {
			t.Errorf("%s: AssetFromMetadata = %s %v; Classify = %s %v", name, a.Family.Name, assessed, f.Name, ok)
		}
		if assessed {
			_ = Assess(a)
		}
		status := Unassessed
		if ok {
			status = f.PQCStatus
		}
		finding := Finding{Status: status, Family: f.Name, Primitive: "protocol"}
		mig, _ := MigrationPath(finding, nil)
		_, _ = MigrationPriority(finding, mig, ReachabilityReachable)
		if c, cok := ClassifyClassical(m); !cok || c.Status == ClassicalUnassessed {
			t.Errorf("%s: classical %s %v; want a status", name, c.Status, cok)
		}
	}
}

// The ffdhe key-agreement fallback reads algorithmPrimitive as every other
// field is read: case and surrounding space do not matter.
func TestFFDHEKeyAgreePrimitiveIsNormalized(t *testing.T) {
	for _, primitive := range []string{"Key-Agree", " key-agree", "KEY-AGREE "} {
		m := md("algorithmPrimitive", primitive, "algorithmName", "ffdhe2048")
		if f, ok := Classify(m); !ok || f.Name != "DH" || f.PQCStatus != Vulnerable {
			t.Errorf("%q: Classify = %s %s %v; want DH vulnerable", primitive, f.Name, f.PQCStatus, ok)
		}
		if c, ok := ClassifyClassical(m); !ok || c.Family != "DH" {
			t.Errorf("%q: classical %s %q %v; want judged by DH", primitive, c.Status, c.Family, ok)
		}
		if a, ok := AssetFromMetadata(m); !ok || a.Family.Name != "DH" {
			t.Errorf("%q: AssetFromMetadata = %s %v; want DH", primitive, a.Family.Name, ok)
		}
	}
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

// rustls spells its TLS 1.3 suites with a TLS13 prefix, and RFC 8998 names
// the SM suites; both are read as the suites they are.
func TestTLSRustlsAndSMSuites(t *testing.T) {
	for _, name := range []string{"TLS13_AES_128_GCM_SHA256", "TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256", "TLS_SM4_GCM_SM3", "TLS_SM4_CCM_SM3"} {
		if !IsTLSSuite(name) {
			t.Errorf("IsTLSSuite(%q) = false", name)
		}
	}
	aes := md("algorithmFamily", "AES", "algorithmName", "AES-128-GCM", "keyLength", "128", "protocolType", "tls", "protocolCipherSuites", "TLS13_AES_128_GCM_SHA256")
	checkTLS(t, []tlsCase{
		{aes, "", Unassessed, ClassicalAcceptable, "AES", nil},
		{md("algorithmFamily", "ChaCha20", "algorithmName", "ChaCha20-Poly1305", "protocolType", "tls", "protocolCipherSuites", "TLS13_CHACHA20_POLY1305_SHA256"), "", Unassessed, ClassicalAcceptable, "ChaCha20", nil},
		{md("protocolType", "tls", "protocolCipherSuites", "TLS_SM4_GCM_SM3"), "", Unassessed, ClassicalAcceptable, "SM4", nil},
	})
}

// A list written as code is read entry by entry: brackets, quotes, braces, a
// tls. prefix and []uint16 are list punctuation.
func TestTLSListPunctuation(t *testing.T) {
	suites := func(v string) map[string]string { return md("protocolType", "tls", "protocolCipherSuites", v) }
	cases := make([]tlsCase, 0, 7)
	for _, v := range []string{
		"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
		"TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256",
		"TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256",
		"['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256']",
		`["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]`,
		"[]uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256}",
	} {
		cases = append(cases, tlsCase{suites(v), "", Unassessed, ClassicalAcceptable, "AES", nil})
	}
	cases = append(cases,
		tlsCase{suites("[]uint16{\n\t\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\t\ttls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,\n\t}"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		tlsCase{suites("['TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'TLS_AES_128_GCM_SHA256']"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
	)
	checkTLS(t, cases)
}

// The protocol's own name beside protocolType names no algorithm.
func TestTLSProtocolLabelIsNoUnknownWord(t *testing.T) {
	cases := make([]tlsCase, 0, 3)
	for _, label := range []string{"TLS", "SSL", "DTLS"} {
		cases = append(cases, tlsCase{md("protocolType", "tls", "algorithmName", label, "protocolCipherSuites", "TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil})
	}
	checkTLS(t, cases)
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

// An unknown-word reason quotes the entry as written, without list punctuation.
func TestTLSUnknownWordReasonQuotesTheEntry(t *testing.T) {
	for v, want := range map[string]string{
		"['GREASE', 'TLS_AES_128_GCM_SHA256']":             `"GREASE"`,
		"[]uint16{tls.GREASE, tls.TLS_AES_128_GCM_SHA256}": `"GREASE"`,
		"{GREASE, TLS_AES_128_GCM_SHA256}":                 `"GREASE"`,
	} {
		a, _ := ClassifyClassical(md("protocolType", "tls", "protocolCipherSuites", v))
		if !strings.HasPrefix(a.Reason, want+" spells no known algorithm") {
			t.Errorf("%q: reason %q; want it to quote %s", v, a.Reason, want)
		}
	}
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
		{tls("AES-128-GCM", "TLS13_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{tls("ML-DSA-65", "TLS_AES_128_GCM_SHA256"), "", Unassessed, ClassicalAcceptable, "ML-DSA", nil},
		{tls("X25519", "TLS_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalAcceptable, "ECDH", nil},
		{tls("X25519MLKEM768", "TLS_AES_128_GCM_SHA256"), "X25519MLKEM768", Hybrid, ClassicalAcceptable, "X25519MLKEM768", nil},
		{tls("ML-KEM-768", "TLS_AES_128_GCM_SHA256"), "ML-KEM", Safe, ClassicalAcceptable, "ML-KEM", nil},
		{tls("TLS_PSK_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
	})
}

// An OpenSSL keyword selects the suites of its key exchange or authentication, so PQC is never
// better than that family; in a "+" join the worst part decides.
func TestTLSCipherStringKeywordsSelect(t *testing.T) {
	for entry, want := range map[string]string{
		"RSA": "RSA", "aRSA": "RSA",
		"EECDH": "ECDH", "kEECDH": "ECDH", "ECDHE": "ECDH", "kECDHE": "ECDH", "EECDH+AESGCM": "ECDH",
		"EDH": "DH", "kEDH": "DH", "DHE": "DH", "kDHE": "DH",
	} {
		m := md("protocolType", "tls", "protocolCipherSuites", entry)
		if f, ok := Classify(m); !ok || f.Name != want || f.PQCStatus != Vulnerable {
			t.Errorf("%q: Classify = %s %s %v; want %s vulnerable", entry, f.Name, f.PQCStatus, ok, want)
		}
		if a, _ := ClassifyClassical(m); a.Status != ClassicalUnassessed || !slices.Contains(a.Missing, FactIdentity) {
			t.Errorf("%q: classical %s %v; want unassessed missing identity", entry, a.Status, a.Missing)
		}
	}
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "protocolCipherSuites", "aRSA+RC4"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits, FactIdentity}},
		// kRSA selects the static RSA suites.
		{md("protocolType", "tls", "protocolCipherSuites", "kRSA+AES"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits, FactIdentity}},
		{md("protocolType", "tls", "protocolCipherSuites", "kRSA+RC4"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits, FactIdentity}},
		{md("protocolType", "tls", "protocolCipherSuites", "-kRSA:!kEECDH"), "", Unassessed, ClassicalUnassessed, "", nil},
		{md("protocolType", "tls", "protocolCipherSuites", "KRSA"), "", Unassessed, ClassicalUnassessed, "", nil},
	})
}

// A cipher-list entry that selects suites it does not name says so, not that
// it spells no known algorithm.
func TestTLSSelectorReason(t *testing.T) {
	for _, entry := range []string{"X25519", "RC4", "kRSA"} {
		a, _ := ClassifyClassical(md("protocolType", "tls", "protocolCipherSuites", entry+":GREASE"))
		if strings.Contains(a.Reason, `"`+entry+`" spells no known algorithm`) {
			t.Errorf("%s: reason %q", entry, a.Reason)
		}
	}
	a, _ := ClassifyClassical(md("protocolType", "tls", "protocolCipherSuites", "X25519"))
	if !strings.HasPrefix(a.Reason, `"X25519" selects cipher suites it does not name`) {
		t.Errorf("X25519: reason %q", a.Reason)
	}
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
		{suites("kRSA"), "RSA", Vulnerable, ClassicalDeprecated, "static-rsa", []Fact{FactKeyBits, FactIdentity}},
		{suites("RC4-SHA"), "RSA", Vulnerable, ClassicalBroken, "RC4", []Fact{FactKeyBits}},
		{suites("AES128-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "SHA-1", []Fact{FactKeyBits}},
		{suites("TLSv1.2"), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}},
		{suites("eNULL"), "", Unassessed, ClassicalBroken, "null-cipher", []Fact{FactIdentity}},
		{suites("aNULL"), "", Unassessed, ClassicalBroken, "anonymous", []Fact{FactIdentity}},
		{md("protocolType", "tls", "protocolVersion", "SSL 3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("protocolType", "tls", "protocolVersion", "TLS 1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{md("protocolType", "tls", "algorithmName", "X25519MLKEM768", "protocolVersion", "1.3"), "X25519MLKEM768", Hybrid, ClassicalAcceptable, "X25519MLKEM768", nil},
		// Producer shapes: the version's protocol is in protocolName.
		{md("protocolType", "tls", "protocolName", "SSL", "protocolVersion", "3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("protocolType", "tls", "protocolName", "SSL", "protocolVersion", "2.0"), "", Unassessed, ClassicalBroken, "SSL 2.0", nil},
		{md("protocolType", "tls", "protocolName", "TLS", "protocolVersion", "1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{md("protocolType", "tls", "protocolName", "DTLS", "protocolVersion", "1.0"), "", Unassessed, ClassicalDeprecated, "DTLS 1.0", nil},
		{suites("TLS_NULL_WITH_NULL_NULL"), "", Unassessed, ClassicalBroken, "null-cipher", nil},
	})
}

// protocolName says whose version a bare number is, in any case, before
// protocolType; a name that is no TLS label, or has no such version, leaves it to protocolType.
func TestTLSProtocolNameReadsTheVersion(t *testing.T) {
	version := func(protocolType, name, v string) map[string]string {
		return md("protocolType", protocolType, "protocolName", name, "protocolVersion", v)
	}
	checkTLS(t, []tlsCase{
		{version("tls", "SSL", "3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{version("tls", "ssl", "2.0"), "", Unassessed, ClassicalBroken, "SSL 2.0", nil},
		{version("tls", "TLS", "1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{version("tls", "SSL", "1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{version("tls", "DTLS", "1.0"), "", Unassessed, ClassicalDeprecated, "DTLS 1.0", nil},
		{version("tls", "Dtls", "1.2"), "", Unassessed, ClassicalAcceptable, "DTLS 1.2", nil},
		{version("dtls", "DTLS", "1.0"), "", Unassessed, ClassicalDeprecated, "DTLS 1.0", nil},
		{version("tls", "OpenSSL", "1.2"), "", Unassessed, ClassicalAcceptable, "TLS 1.2", nil},
	})
}

// DTLS versions have their own rules: DTLS 1.0 is deprecated, not with the
// TLS 1.0 reason, and DTLS 1.2 and 1.3 are acceptable.
func TestDTLSVersions(t *testing.T) {
	dtls := func(v string) map[string]string { return md("protocolType", "dtls", "protocolVersion", v) }
	checkTLS(t, []tlsCase{
		{dtls("1.0"), "", Unassessed, ClassicalDeprecated, "DTLS 1.0", nil},
		{dtls("DTLSv1"), "", Unassessed, ClassicalDeprecated, "DTLS 1.0", nil},
		{dtls("1.2"), "", Unassessed, ClassicalAcceptable, "DTLS 1.2", nil},
		{dtls("DTLS 1.3"), "", Unassessed, ClassicalAcceptable, "DTLS 1.3", nil},
		{dtls("TLS 1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
	})
	tls10, _ := ClassifyClassical(md("protocolType", "tls", "protocolVersion", "1.0"))
	dtls10, _ := ClassifyClassical(md("protocolType", "tls", "protocolName", "DTLS", "protocolVersion", "1.0"))
	if dtls10.Reason == tls10.Reason || !strings.Contains(dtls10.Reason, "DTLS 1.0") {
		t.Errorf("DTLS 1.0 reason %q; TLS 1.0 reason %q", dtls10.Reason, tls10.Reason)
	}
}

// A version glued beside other words in algorithmName ("TLS1.2 PRF") is no
// version and makes no TLS finding: such findings read as on any other finding.
func TestVersionBesideOtherWordsIsNoVersion(t *testing.T) {
	for _, name := range []string{"TLS1.3 HKDF", "TLSv1 KDF", "TLS1.2 PRF", "TLS 1 PRF", "SSLv3 MAC"} {
		m := md("algorithmName", name)
		if isTLSFinding(m) {
			t.Errorf("%q is a TLS finding", name)
		}
		if a, ok := ClassifyClassical(m); ok || a.Status != ClassicalUnassessed {
			t.Errorf("%q: classical %s %v", name, a.Status, ok)
		}
		if f, ok := Classify(m); ok {
			t.Errorf("%q: Classify = %s", name, f.Name)
		}
		if a, _ := ClassifyClassical(md("protocolType", "tls", "algorithmName", name)); a.Component != "" {
			t.Errorf("%q in a TLS finding: decided by the version %s", name, a.Component)
		}
	}
}

// A list in algorithmName, split by punctuation, is read entry by entry, its
// versions included.
func TestVersionInAListIsAVersion(t *testing.T) {
	tls := func(name string) map[string]string { return md("protocolType", "tls", "algorithmName", name) }
	checkTLS(t, []tlsCase{
		{tls("SSLv3,AES-128-GCM"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{tls("TLSv1,TLSv1.2"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{tls(`["SSLv3", "TLSv1.2"]`), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("algorithmName", "TLSv1,TLSv1.2"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
	})
	if !isTLSFinding(md("algorithmName", "TLSv1,TLSv1.2")) {
		t.Error(`{algorithmName: "TLSv1,TLSv1.2"} is no TLS finding`)
	}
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

// A protocol version names no key exchange, as a TLS 1.3 suite does not: it
// keeps PQC unassessed unless another entry states one.
func TestProtocolVersionNamesNoKeyExchange(t *testing.T) {
	version := func(name, v string) map[string]string {
		return md("protocolType", "tls", "algorithmName", name, "protocolVersion", v)
	}
	checkTLS(t, []tlsCase{
		{version("X25519MLKEM768", "1.3"), "X25519MLKEM768", Hybrid, ClassicalAcceptable, "X25519MLKEM768", nil},
		{version("ML-KEM-768", "1.2"), "ML-KEM", Safe, ClassicalAcceptable, "ML-KEM", nil},
		{version("X25519", "1.3"), "ECDH", Vulnerable, ClassicalAcceptable, "ECDH", nil},
		{version("AES-128-GCM", "1.3"), "", Unassessed, ClassicalAcceptable, "AES", nil},
		{md("protocolType", "tls", "protocolVersion", "1.3"), "", Unassessed, ClassicalAcceptable, "TLS 1.3", nil},
		{md("protocolType", "tls", "protocolVersion", "1.2", "protocolCipherSuites", "TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
	})
}

// A version keyword in a cipher list is an OpenSSL selector, not the
// protocol: never better than unassessed, and no classical status of its own.
func TestTLSVersionInACipherListSelects(t *testing.T) {
	suites := func(v string) map[string]string { return md("protocolType", "tls", "protocolCipherSuites", v) }
	cases := make([]tlsCase, 0, 5)
	for _, v := range []string{"TLSv1.2", "TLSv1", "TLSv1.0", "SSLv3", "TLS_AES_128_GCM_SHA256:TLSv1.2"} {
		cases = append(cases, tlsCase{suites(v), "", Unassessed, ClassicalUnassessed, "", []Fact{FactIdentity}})
	}
	checkTLS(t, cases)
}

// A version written with a space or underscore is that version, and so is a
// protocol label a space apart from a bare number, in any field.
func TestTLSVersionWithASpace(t *testing.T) {
	checkTLS(t, []tlsCase{
		{md("protocolType", "tls", "protocolVersion", "SSL 3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("algorithmName", "SSL 3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("protocolVersion", "SSL_3.0"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
		{md("protocolVersion", "TLS 1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{md("protocolType", "dtls", "protocolVersion", "TLS 1.0"), "", Unassessed, ClassicalDeprecated, "TLS 1.0", nil},
		{md("algorithmName", "TLS 1.2"), "", Unassessed, ClassicalAcceptable, "TLS 1.2", nil},
		{md("protocolType", "ssl", "algorithmName", "SSL 3"), "", Unassessed, ClassicalBroken, "SSL 3.0", nil},
	})
	if !isTLSFinding(md("protocolVersion", "TLS 1.0")) {
		t.Error(`{protocolVersion: "TLS 1.0"} is no TLS finding`)
	}
	if got := fieldEntries("protocolVersion", "TLS 1.2, TLS:1.3 AES 128"); !slices.Equal(got, []string{"TLS 1.2", "TLS", "1.3", "AES", "128"}) {
		t.Errorf("fieldEntries(protocolVersion) = %q", got)
	}
	if got := fieldEntries("algorithmName", "TLS 1.2 AES"); !slices.Equal(got, []string{"TLS", "1.2", "AES"}) {
		t.Errorf("fieldEntries(algorithmName) = %q", got)
	}
}

// A label and number inside a longer algorithmName are no protocol version:
// those findings read as they did before TLS versions were classified.
func TestTLSVersionNumberInAName(t *testing.T) {
	for _, m := range []map[string]string{
		md("algorithmName", "TLS 1 PRF", "algorithmPrimitive", "kdf"),
		md("algorithmName", "TLS 1.2 PRF", "algorithmPrimitive", "kdf"),
		md("algorithmName", "SSL 3.0 MAC", "algorithmPrimitive", "mac"),
		md("algorithmName", "TLS 1 PRF"),
	} {
		if isTLSFinding(m) {
			t.Errorf("%v is a TLS finding", m)
		}
		if f, ok := Classify(m); ok {
			t.Errorf("Classify(%v) = %q", m, f.Name)
		}
		if c, ok := ClassifyClassical(m); ok || c.Status != ClassicalUnassessed || c.Component != "" {
			t.Errorf("ClassifyClassical(%v) = %q %q %v", m, c.Status, c.Component, ok)
		}
	}
}

// OpenSSL keywords for NULL, anonymous and export suites enable them, so they
// are broken; switched off they are skipped.
func TestTLSBrokenSuiteKeywords(t *testing.T) {
	suites := func(v string) map[string]string { return md("protocolType", "tls", "protocolCipherSuites", v) }
	cases := make([]tlsCase, 0, 12)
	for keyword, marker := range map[string]string{
		"eNULL": "null-cipher", "NULL": "null-cipher", "COMPLEMENTOFALL": "null-cipher",
		"aNULL": "anonymous", "EXPORT": "export", "EXP": "export",
	} {
		cases = append(cases, tlsCase{suites(keyword), "", Unassessed, ClassicalBroken, marker, []Fact{FactIdentity}})
	}
	cases = append(cases,
		tlsCase{suites("ADH"), "DH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactKeyBits, FactIdentity}},
		tlsCase{suites("AECDH"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactCurve, FactIdentity}},
		tlsCase{suites("aNULL+EECDH"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", []Fact{FactCurve, FactIdentity}},
		tlsCase{suites("!aNULL:-eNULL:!EXP"), "", Unassessed, ClassicalUnassessed, "", nil},
	)
	checkTLS(t, cases)
}
