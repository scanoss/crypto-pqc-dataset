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

// A protocol version is not_applicable to PQC, with a classical status: SSL is
// broken, TLS 1.0 and 1.1 are deprecated, TLS 1.2 and 1.3 are acceptable.
func TestTLSProtocolVersions(t *testing.T) {
	checkTLS(t, []tlsCase{
		{tlsProtocolFinding("TLSv1", "1.0"), "TLS 1.0", NotApplicable, ClassicalDeprecated, "TLS 1.0", nil},
		{tlsProtocolFinding("TLSv1.1", "1.1"), "TLS 1.1", NotApplicable, ClassicalDeprecated, "TLS 1.1", nil},
		{tlsProtocolFinding("TLSv1.2", "1.2"), "TLS 1.2", NotApplicable, ClassicalAcceptable, "TLS 1.2", nil},
		{tlsProtocolFinding("TLSv1.3", "1.3"), "TLS 1.3", NotApplicable, ClassicalAcceptable, "TLS 1.3", nil},
		{md("assetType", "protocol", "protocolType", "ssl", "protocolVersion", "3.0", "algorithmName", "SSLv3"), "SSL 3.0", NotApplicable, ClassicalBroken, "SSL 3.0", nil},
		{md("algorithmName", "SSLv2"), "SSL 2.0", NotApplicable, ClassicalBroken, "SSL 2.0", nil},
		// protocolType and protocolVersion alone spell the version.
		{md("protocolType", "tls", "protocolVersion", "1.1"), "TLS 1.1", NotApplicable, ClassicalDeprecated, "TLS 1.1", nil},
		{md("algorithmName", "VersionTLS13"), "TLS 1.3", NotApplicable, ClassicalAcceptable, "TLS 1.3", nil},
	})
	if _, ok := ClassifyClassical(md("protocolVersion", "1.2")); ok {
		t.Error("a bare version number with no protocol type was read as a TLS version")
	}
	if _, ok := ClassifyClassical(md("algorithmName", "SSLv23")); ok {
		t.Error("SSLv23, OpenSSL's any-version method, was read as a protocol version")
	}
}

// A cipher suite is judged through its components: a quantum-vulnerable key
// exchange or authentication makes it vulnerable, a TLS 1.3 suite names only
// symmetric parts, and the classical status is its worst component's.
func TestTLSCipherSuites(t *testing.T) {
	checkTLS(t, []tlsCase{
		// TLS 1.3 suites: the key exchange is negotiated apart from the suite.
		{tlsSuiteFinding("TLS_AES_256_GCM_SHA384"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
		{tlsSuiteFinding("TLS_CHACHA20_POLY1305_SHA256"), "ChaCha20", NotApplicable, ClassicalAcceptable, "ChaCha20", nil},
		// The curve and the RSA key size are negotiated, never in the name.
		{tlsSuiteFinding("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		{tlsSuiteFinding("ECDHE-RSA-AES128-GCM-SHA256"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve, FactKeyBits}},
		{tlsSuiteFinding("ECDHE-ECDSA-AES256-GCM-SHA384"), "ECDH", Vulnerable, ClassicalUnassessed, "ECDH", []Fact{FactCurve}},
		{tlsSuiteFinding("DHE-RSA-AES256-GCM-SHA384"), "DH", Vulnerable, ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		// One key size beside two public-key algorithms states neither's.
		{md("protocolCipherSuites", "DHE-RSA-AES256-GCM-SHA384", "keyLength", "2048"), "DH", Vulnerable, ClassicalUnassessed, "DH", []Fact{FactKeyBits}},
		// The suite's SHA is HMAC-SHA1: keyed, so deprecated rather than broken.
		{tlsSuiteFinding("TLS_RSA_WITH_3DES_EDE_CBC_SHA"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("AES256-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "SHA-1", []Fact{FactKeyBits}},
		{tlsSuiteFinding("DES-CBC3-SHA"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RC4-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC4", nil},
		{tlsSuiteFinding("NULL-SHA256"), "RSA", Vulnerable, ClassicalBroken, "null-cipher", nil},
		// A tie between broken components goes to the first in the name.
		{tlsSuiteFinding("EXP-RC4-MD5"), "RSA", Vulnerable, ClassicalBroken, "export", nil},
		{tlsSuiteFinding("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"), "RSA", Vulnerable, ClassicalBroken, "export", nil},
		{tlsSuiteFinding("TLS_RSA_WITH_NULL_SHA"), "RSA", Vulnerable, ClassicalBroken, "null-cipher", nil},
		// A pre-shared key is no public-key algorithm.
		{tlsSuiteFinding("PSK-AES128-CBC-SHA"), "AES", NotApplicable, ClassicalDeprecated, "SHA-1", nil},
		{tlsSuiteFinding("TLS_PSK_WITH_AES_128_GCM_SHA256"), "AES", NotApplicable, ClassicalAcceptable, "AES", nil},
		// An anonymous suite authenticates no peer.
		{tlsSuiteFinding("TLS_DH_anon_WITH_AES_128_CBC_SHA"), "DH", Vulnerable, ClassicalBroken, "anonymous", nil},
		{tlsSuiteFinding("TLS_ECDH_anon_WITH_AES_256_CBC_SHA"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", nil},
		{tlsSuiteFinding("ADH-AES256-GCM-SHA384"), "DH", Vulnerable, ClassicalBroken, "anonymous", nil},
		{tlsSuiteFinding("AECDH-AES128-SHA"), "ECDH", Vulnerable, ClassicalBroken, "anonymous", nil},
		// SSLv2-era OpenSSL names are RSA key transport too.
		{tlsSuiteFinding("RC2-CBC-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC2", nil},
		{tlsSuiteFinding("DES-CBC3-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "3DES", []Fact{FactKeyBits}},
		{tlsSuiteFinding("RC4-64-MD5"), "RSA", Vulnerable, ClassicalBroken, "RC4", nil},
		{tlsSuiteFinding("IDEA-CBC-MD5"), "RSA", Vulnerable, ClassicalDeprecated, "IDEA", []Fact{FactKeyBits}},
		{tlsSuiteFinding("EXP-RC2-CBC-MD5"), "RSA", Vulnerable, ClassicalBroken, "export", nil},
		{tlsSuiteFinding("AES128-CCM8"), "RSA", Vulnerable, ClassicalUnassessed, "RSA", []Fact{FactKeyBits}},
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
	for _, name := range []string{"HIGH", "!aNULL", "DEFAULT", "@SECLEVEL=2", "ALL:!COMPLEMENTOFDEFAULT", "aNULL", "kRSA", "AESGCM", "TLS_FALLBACK_SCSV", "TLS_EMPTY_RENEGOTIATION_INFO_SCSV"} {
		m := tlsSuiteFinding(name)
		if f, ok := Classify(m); ok {
			t.Errorf("Classify(%q) = %s %s; want unassessed", name, f.Name, f.PQCStatus)
		}
		if a, ok := ClassifyClassical(m); ok || a.Status != ClassicalUnassessed {
			t.Errorf("ClassifyClassical(%q) = %s, %v; want unassessed", name, a.Status, ok)
		}
	}
}

// The hyphen form is read as a suite only in a TLS finding, and only when it
// opens with its key exchange or is a listed RSA key-transport name; outside
// TLS the name keeps its compound reading.
func TestTLSOpenSSLFormNeedsATLSFinding(t *testing.T) {
	for name, want := range map[string]string{"AES256-SHA": "AES", "AES-256-GCM": "AES", "pbkdf2-sha-256": "PBKDF2"} {
		if f, _ := Classify(md("algorithmName", name)); f.Name != want {
			t.Errorf("Classify(%q) outside TLS = %s; want %s", name, f.Name, want)
		}
	}
	for _, name := range []string{"AES-256-GCM", "AES-CBC-SHA256", "pbkdf2-sha-256", "AES-128-CBC-HMAC-SHA256", "SHA256-RSA", "Serpent-CBC-SHA256", "AES128-SHA-384", "CHACHA20POLY1305-SHA-384"} {
		if _, _, ok := suiteOf(md("algorithmName", name, "protocolType", "tls")); ok {
			t.Errorf("%q in a TLS finding was read as a cipher suite", name)
		}
	}
}

// ChaCha20 suites carry ChaCha20's own reason, not the AES text.
func TestTLSChaCha20Reason(t *testing.T) {
	a, _ := ClassifyClassical(tlsSuiteFinding("TLS_CHACHA20_POLY1305_SHA256"))
	if !strings.Contains(a.Reason, "RFC 8439") || strings.Contains(a.Reason, "AES") {
		t.Errorf("reason %q", a.Reason)
	}
}

// Export suites cite the attacks that break them, not only the BCP.
func TestTLSExportCitesTheAttacks(t *testing.T) {
	a, _ := ClassifyClassical(tlsSuiteFinding("EXP-RC4-MD5"))
	var docs []string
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
		"unknown key":         base + "  colour: red\n",
		"unknown family":      base + "  words:\n    - {spelling: X, families: [RSAX]}\n",
		"alias, not family":   base + "  words:\n    - {spelling: X, families: [ECDHE]}\n",
		"unknown marker":      base + "  words:\n    - {spelling: X, markers: [n]}\n",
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
		{"algorithmName": "-TLSv1"},
		{"protocolVersion": "-SSLv3", "protocolType": "tls"},
		{"algorithmName": "!RC4"},
		{"algorithmName": "!MD5"},
		{"protocolCipherSuites": "!RC4-SHA", "protocolType": "tls"},
	} {
		if f, ok := Classify(md); ok {
			t.Errorf("%v: classified as %s", md, f.Name)
		}
		if a, ok := ClassifyClassical(md); ok {
			t.Errorf("%v: classical %s", md, a.Status)
		}
	}
}

func TestChaCha20AloneIsNoOpenSSLSuite(t *testing.T) {
	for _, name := range []string{"CHACHA20-POLY1305", "AES-256-CBC-SHA256", "3DES-SHA256"} {
		if parts, _, ok := suiteOf(map[string]string{"algorithmName": name, "protocolType": "tls"}); ok {
			t.Errorf("%s: read as a suite %v", name, parts)
		}
	}
	if _, _, ok := suiteOf(map[string]string{"algorithmName": "ECDHE-RSA-CHACHA20-POLY1305", "protocolType": "tls"}); !ok {
		t.Error("ECDHE-RSA-CHACHA20-POLY1305: not read")
	}
}
