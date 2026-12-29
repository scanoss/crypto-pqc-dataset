// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"strings"
	"testing"
)

// Loading rejects a tls.yaml an edit could get wrong.
func TestTLSRejectsBadYAML(t *testing.T) {
	base := "cipher_suites:\n  prefixes: [TLS]\n  endings: [SHA]\n  default_key_exchange: RSA\n"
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
