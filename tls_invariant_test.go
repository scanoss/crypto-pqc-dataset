// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// tlsInvariantValues are the values each field takes in TestTLSWorstPartBoundsEveryResult.
var tlsInvariantValues = []struct {
	field  string
	values []string
}{
	{"algorithmName", []string{
		"", "AES-128-GCM", "RSA", "ECDHE", "ML-KEM-768", "X25519MLKEM768", "TLS_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_AES_128_CBC_SHA", "RC4-SHA", "TLSv1.3", "SSLv3", "ffdhe2048", "brainpoolP256r1tls13",
		"HIGH", "!RC4:AES", "X25519:ML-KEM-768", "TLS", "RC4-128",
	}},
	{"algorithmFamily", []string{"", "AES", "RSA", "ML-KEM"}},
	{"protocolType", []string{"", "tls"}},
	{"protocolName", []string{"", "SSL", "DTLS"}},
	{"protocolVersion", []string{"", "1.0", "1.2", "1.3", "3.0", "TLSv1.3", "-TLSv1", "1.2,1.3", "TLS 1.0"}},
	{"protocolCipherSuites", []string{
		"", "TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_NULL_SHA", "EXP-RC4-MD5", "ADH-AES256-GCM-SHA384",
		"TLS_RSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES256-GCM-SHA384", "HIGH:!aNULL", "DEFAULT",
		"!RC4-SHA:TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA", "25519-ChaChaPoly-BLAKE2b", "RC4",
		"TLS13_AES_128_GCM_SHA256", "['TLS_AES_128_GCM_SHA256', 'RC4-SHA']",
	}},
	{"algorithmPrimitive", []string{"", "key-agree", "mac"}},
}

// tlsInvariantAnchors are fixed verdicts, not derived from fieldEntries, so a
// splitting bug cannot hide from the invariant.
var tlsInvariantAnchors = []struct {
	finding map[string]string
	want    tlsVerdict
}{
	{map[string]string{"protocolType": "tls", "algorithmName": "SSLv3,AES-128-GCM"}, tlsVerdict{pqc: Unassessed, classical: ClassicalBroken}},
	{map[string]string{"protocolType": "tls", "algorithmName": "TLSv1 KDF"}, tlsVerdict{pqc: Unassessed, classical: ClassicalUnassessed, identity: true}},
	{map[string]string{"protocolType": "tls", "algorithmName": "SSLv3 AES-128-GCM"}, tlsVerdict{pqc: Unassessed, classical: ClassicalUnassessed, identity: true}},
	{map[string]string{"protocolType": "tls", "algorithmName": "TLSv1 AES-128-GCM"}, tlsVerdict{pqc: Unassessed, classical: ClassicalUnassessed, identity: true}},
	{map[string]string{"protocolCipherSuites": "TLS_AES_128_GCM_SHA256:AES128-GCM-SHA256"}, tlsVerdict{pqc: Vulnerable, classical: ClassicalDeprecated, lacksFact: true}},
	{map[string]string{"protocolType": "tls", "protocolCipherSuites": "kRSA:ECDHE-ECDSA-AES256-GCM-SHA384"}, tlsVerdict{pqc: Vulnerable, classical: ClassicalDeprecated, identity: true, lacksFact: true}},
}

// tlsInvariantFacts are the facts beside the entries, each value of each
// field once: a key size, a curve, a classical half and a signature.
var tlsInvariantFacts = []map[string]string{
	{},
	{"keyLength": "1024", "classicalAlgorithm": "X25519"},
	{"keyLength": "2048", "signatureAlgorithm": "SHA256withRSA"},
	{"curve": "secp160r1", "signatureAlgorithm": "ML-DSA-65"},
	{"curve": "P-256", "classicalAlgorithm": "RSA"},
}

// tlsInvariantFields are the fields whose entries bound a TLS finding.
var tlsInvariantFields = []string{"algorithmName", "algorithmFamily", "signatureAlgorithm", "protocolVersion", "protocolCipherSuites"}

// tlsVerdict is a finding's result on both axes, unassessed when not classified.
type tlsVerdict struct {
	pqc       Status
	classical ClassicalStatus
	identity  bool
	// lacksFact is a missing key_bits or curve.
	lacksFact bool
}

func tlsVerdictOf(m map[string]string) tlsVerdict {
	v := tlsVerdict{pqc: Unassessed, classical: ClassicalUnassessed}
	if f, ok := Classify(m); ok {
		v.pqc = f.PQCStatus
	}
	if c, ok := ClassifyClassical(m); ok {
		v.classical = c.Status
		v.identity = slices.Contains(c.Missing, FactIdentity)
		v.lacksFact = slices.Contains(c.Missing, FactKeyBits) || slices.Contains(c.Missing, FactCurve)
	} else {
		v.identity = true
	}
	return v
}

// No TLS finding reads better, on either axis, than its worst entry read alone (an entry naming
// no key exchange bounds PQC only when none is stated), and Classify and AssetFromMetadata agree.
func TestTLSWorstPartBoundsEveryResult(t *testing.T) {
	alone := map[string]tlsVerdict{}
	combinations, violations := 0, 0
	report := func(format string, args ...any) {
		violations++
		if violations <= 20 {
			t.Errorf(format, args...)
		}
	}
	m := map[string]string{}
	var walk func(i int)
	walk = func(i int) {
		if i < len(tlsInvariantValues) {
			for _, v := range tlsInvariantValues[i].values {
				m[tlsInvariantValues[i].field] = v
				walk(i + 1)
			}
			return
		}
		for _, facts := range tlsInvariantFacts {
			// Facts, protocolName and algorithmPrimitive vary one at a time, to bound the run.
			if len(facts) > 0 && (m["algorithmPrimitive"] != "" || m["protocolName"] != "") ||
				m["protocolName"] != "" && m["algorithmPrimitive"] != "" {
				continue
			}
			combinations++
			finding := maps.Clone(facts)
			for k, v := range m {
				if v != "" {
					finding[k] = v
				}
			}
			checkInvariant(t, finding, alone, report)
		}
	}
	walk(0)
	for _, a := range tlsInvariantAnchors {
		if got := tlsVerdictOf(a.finding); got != a.want {
			report("%v: %+v; want %+v", a.finding, got, a.want)
		}
	}
	t.Logf("%d combinations, %d violations", combinations, violations)
}

// checkInvariant checks one finding against each of its entries read alone.
func checkInvariant(t *testing.T, finding map[string]string, alone map[string]tlsVerdict, report func(string, ...any)) {
	t.Helper()
	got := checkFinding(t, finding, report)
	if !isTLSFinding(finding) {
		return
	}
	stated := slices.ContainsFunc(readTLS(finding), func(p tlsPart) bool { s, _ := p.keyExchange(); return s })
	for _, field := range tlsInvariantFields {
		for _, entry := range fieldEntries(field, finding[field]) {
			bare := md("protocolType", cmp.Or(finding["protocolType"], "tls"), "protocolName", finding["protocolName"], field, entry, "algorithmPrimitive", finding["algorithmPrimitive"])
			one := maps.Clone(bare)
			for _, k := range []string{"keyLength", "curve", "classicalAlgorithm"} {
				one[k] = finding[k]
			}
			maps.DeleteFunc(one, func(_, v string) bool { return v == "" })
			maps.DeleteFunc(bare, func(_, v string) bool { return v == "" })
			part, bareVerdict := verdictOnce(alone, one), verdictOnce(alone, bare)
			if strings.HasPrefix(entry, "!") || strings.HasPrefix(entry, "-") || mustTLS().protocolTypes[normalize(entry)] {
				continue // switched off, or the protocol's own name: no algorithm in use
			}
			namesNone := slices.ContainsFunc(readTLS(one), func(p tlsPart) bool { _, n := p.keyExchange(); return n })
			if pqcRank[got.pqc] > pqcRank[part.pqc] && (!namesNone || !stated) {
				report("%v: PQC %s, more favorable than %s=%q alone (%s)", finding, got.pqc, field, entry, part.pqc)
			}
			// A finding missing a size or curve is bounded by the entry read without them.
			bound := part.classical
			if got.classical == ClassicalUnassessed && got.lacksFact {
				bound = bareVerdict.classical
			}
			if classicalRank[got.classical] < classicalRank[bound] {
				report("%v: classical %s, more favorable than %s=%q alone (%s)", finding, got.classical, field, entry, part.classical)
			}
			if part.identity && !got.identity {
				report("%v: %s=%q spells nothing known, and Missing lacks identity", finding, field, entry)
			}
		}
	}
}

func verdictOnce(cache map[string]tlsVerdict, m map[string]string) tlsVerdict {
	key := fmt.Sprint(m)
	v, seen := cache[key]
	if !seen {
		v = tlsVerdictOf(m)
		cache[key] = v
	}
	return v
}

// checkFinding runs every entry point on one finding and checks that
// Classify and AssetFromMetadata agree.
func checkFinding(t *testing.T, m map[string]string, report func(string, ...any)) tlsVerdict {
	t.Helper()
	f, ok := Classify(m)
	a, assessed := AssetFromMetadata(m)
	switch {
	case isTLSFinding(m) && (assessed != ok || a.Family.Name != f.Name):
		report("%v: AssetFromMetadata = %s %v; Classify = %s %v", m, a.Family.Name, assessed, f.Name, ok)
	case ok && (!assessed || a.Family.Name != f.Name):
		report("%v: AssetFromMetadata = %s %v; Classify = %s", m, a.Family.Name, assessed, f.Name)
	}
	if assessed {
		_ = Assess(a)
	}
	status := Unassessed
	if ok {
		status = f.PQCStatus
	}
	finding := Finding{Status: status, Family: f.Name, Primitive: m["algorithmPrimitive"]}
	if mig, migrates := MigrationPath(finding, nil); migrates {
		for _, r := range []Reachability{ReachabilityReachable, ReachabilityConfigured} {
			if _, ranked := MigrationPriority(finding, mig, r); !ranked {
				report("%v: a migration path and no priority", m)
			}
		}
	}
	return tlsVerdictOf(m)
}
