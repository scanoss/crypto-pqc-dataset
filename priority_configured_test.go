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
		{
			"group alone",
			Finding{Status: Vulnerable, Family: "ECDH", Primitive: "key-agree", AssetType: "algorithm"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later",
		},
		{
			"group beside a hybrid",
			Finding{Status: Vulnerable, Family: "ECDH", Primitive: "key-agree", AssetType: "algorithm", HybridOffered: true},
			PriorityRuleConfiguredClassicalFallback, PriorityLevelP2, "fallback",
		},
		{
			"ECDSA certificate key",
			Finding{Status: Vulnerable, Family: "ECDSA", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "recorded traffic is not exposed",
		},
		{
			"RSA certificate key",
			Finding{Status: Vulnerable, Family: "RSA", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "TLS_RSA_",
		},
		{
			"RSA signature",
			Finding{Status: Vulnerable, Family: "RSA", Primitive: "signature", AssetType: "algorithm"},
			PriorityRuleConfiguredSignature, PriorityLevelP2, "TLS_RSA_",
		},
		{
			"X25519 private key",
			Finding{Status: Vulnerable, Family: "ECDH", AssetType: "related-crypto-material"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later",
		},
		{
			"suite",
			Finding{Status: Vulnerable, Family: "RSA", AssetType: "protocol"},
			PriorityRuleConfiguredKeyExchange, PriorityLevelP1, "decrypted later",
		},
	}
	for _, c := range cases {
		p, ok := MigrationPriority(c.f, Migration{Path: Upgrade}, ReachabilityConfigured)
		if !ok || p.Rule != c.rule || p.Level != c.level || !strings.Contains(p.Reason, c.hint) {
			t.Errorf("%s: %v %s %s %q", c.name, ok, p.Level, p.Rule, p.Reason)
		}
	}
	// A curve says no use, so beside a hybrid it is the fallback.
	for _, family := range []string{"secp256r1", "EC", "prime256v1", "P-256", "secp384r1", "brainpoolP256r1"} {
		f := Finding{Status: Vulnerable, Family: family, AssetType: "algorithm"}
		if p, _ := MigrationPriority(f, Migration{}, ReachabilityConfigured); p.Rule != PriorityRuleConfiguredKeyExchange || p.Level != PriorityLevelP1 {
			t.Errorf("%s alone: %s %s", family, p.Level, p.Rule)
		}
		f.HybridOffered = true
		if p, _ := MigrationPriority(f, Migration{}, ReachabilityConfigured); p.Rule != PriorityRuleConfiguredClassicalFallback || p.Level != PriorityLevelP2 {
			t.Errorf("%s beside a hybrid: %s %s", family, p.Level, p.Rule)
		}
	}
	// Only a family a TLS group resolves to is a fallback; anything else stays a key exchange.
	for _, f := range []Finding{
		{Status: Vulnerable, Family: "RSA", HybridOffered: true},
		{Status: Vulnerable, Family: "RSA", AssetType: "protocol", HybridOffered: true},
		{Status: Vulnerable, Family: "TLS_RSA_WITH_AES_128_CBC_SHA", AssetType: "protocol", HybridOffered: true},
		{Status: Vulnerable, Family: "SomeUnknownFamily", HybridOffered: true},
		{Status: Vulnerable, Family: "RSA", Primitive: "key-agree", HybridOffered: true},
		{Status: Vulnerable, Family: "RSA", Primitive: "pke", Operation: "encrypt", HybridOffered: true},
	} {
		if p, _ := MigrationPriority(f, Migration{}, ReachabilityConfigured); p.Rule != PriorityRuleConfiguredKeyExchange || p.Level != PriorityLevelP1 {
			t.Errorf("%+v: %s %s; want P1 configured_key_exchange", f, p.Level, p.Rule)
		}
	}
	// A group with a key-exchange use is still the fallback.
	for _, family := range []string{"EC", "ECDH", "DH", "brainpoolP256r1", "SM2"} {
		f := Finding{Status: Vulnerable, Family: family, Primitive: "key-agree", HybridOffered: true}
		if p, _ := MigrationPriority(f, Migration{}, ReachabilityConfigured); p.Rule != PriorityRuleConfiguredClassicalFallback || p.Level != PriorityLevelP2 {
			t.Errorf("%s key-agree beside a hybrid: %s %s", family, p.Level, p.Rule)
		}
	}
	for _, family := range []string{"ffdhe2048", "curveSM2", "brainpoolP256r1tls13"} {
		f := Finding{Status: Vulnerable, Family: family, HybridOffered: true}
		if p, _ := MigrationPriority(f, Migration{}, ReachabilityConfigured); p.Rule != PriorityRuleConfiguredClassicalFallback {
			t.Errorf("%s beside a hybrid: %s %s", family, p.Level, p.Rule)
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
