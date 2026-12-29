// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"strings"
	"testing"
)

// tlsSuiteFinding is a TLS finding as producers report a cipher suite.
func tlsSuiteFinding(suite string) map[string]string {
	return md("assetType", "protocol", "protocolType", "tls", "protocolCipherSuites", suite, "algorithmName", suite)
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

// readsSuite reports whether a TLS finding's algorithmName is read as one suite.
func readsSuite(name string) bool {
	parts := readTLS(md("algorithmName", name, "protocolType", "tls"))
	if len(parts) != 1 {
		return false
	}
	_, ok := parts[0].reading.(suiteReading)
	return ok
}

// The PQC readings the README describes: a suite is as good as its worst component, and a TLS 1.3 suite
// or a lone cipher is unassessed unless another entry states the key exchange.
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
