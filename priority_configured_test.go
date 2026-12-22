// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"strings"
	"testing"
)

// A finding declared in a file is ranked by what it does: a classical key
// exchange first, its fallback beside a hybrid and signatures after.
func TestConfiguredPriority(t *testing.T) {
	cases := []struct {
		name  string
		f     Finding
		rule  PriorityRule
		level PriorityLevel
		hint  string
	}{
		{"group alone", Finding{Status: Vulnerable, Family: "ECDH", Primitive: "key-agree", AssetType: "algorithm"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later"},
		{"group beside a hybrid", Finding{Status: Vulnerable, Family: "ECDH", Primitive: "key-agree", AssetType: "algorithm", HybridOffered: true},
			PriorityRuleConfiguredClassicalFallback, PriorityLevelP2, "fallback"},
		{"ECDSA certificate key", Finding{Status: Vulnerable, Family: "ECDSA", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "Does not expose recorded traffic"},
		{"RSA certificate key", Finding{Status: Vulnerable, Family: "RSA", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "TLS_RSA_"},
		{"RSA signature", Finding{Status: Vulnerable, Family: "RSA", Primitive: "signature", AssetType: "algorithm"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "TLS_RSA_"},
		{"X25519 private key", Finding{Status: Vulnerable, Family: "ECDH", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later"},
		{"suite", Finding{Status: Vulnerable, Family: "RSA", AssetType: "protocol"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later"},
	}
	for _, c := range cases {
		p, ok := MigrationPriority(c.f, Migration{Path: Upgrade}, ReachabilityConfigured)
		if !ok || p.Rule != c.rule || p.Level != c.level || !strings.Contains(p.Reason, c.hint) {
			t.Errorf("%s: %v %s %s %q", c.name, ok, p.Level, p.Rule, p.Reason)
		}
	}
	if !ReachabilityConfigured.Valid() {
		t.Error("configured is not a valid reachability")
	}
	// Code findings keep their rules: the marker only matters for a file.
	p, _ := MigrationPriority(Finding{Status: Vulnerable, Family: "ECDH", Primitive: "key-agree", HybridOffered: true}, Migration{}, ReachabilityReachable)
	if p.Rule != PriorityRuleReachableKeyExchange {
		t.Errorf("reachable with the marker: %s", p.Rule)
	}
}

func TestFFDHEGroupIsAKeyExchange(t *testing.T) {
	f, ok := Classify(map[string]string{"assetType": "algorithm", "algorithmPrimitive": "key-agree", "algorithmName": "ffdhe2048"})
	if !ok || f.PQCStatus != Vulnerable {
		t.Errorf("ffdhe2048 = %s %v", f.Name, f.PQCStatus)
	}
}
