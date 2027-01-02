// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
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
	pqc := Unassessed
	if f, ok := Classify(m); ok {
		pqc = f.PQCStatus
	}
	return tlsVerdictBeside(m, pqc)
}

// tlsVerdictBeside is tlsVerdictOf for a finding Classify has already read.
func tlsVerdictBeside(m map[string]string, pqc Status) tlsVerdict {
	v := tlsVerdict{pqc: pqc, classical: ClassicalUnassessed}
	if c, ok := ClassifyClassical(m); ok {
		v.classical = c.Status
		v.identity = slices.Contains(c.Missing, FactIdentity)
		v.lacksFact = slices.Contains(c.Missing, FactKeyBits) || slices.Contains(c.Missing, FactCurve)
	} else {
		v.identity = true
	}
	return v
}

// tlsInvariantCombinations is how many findings the values above make: 18 names x 4 families x
// 2 types x 9 versions x 15 cipher lists x (5 facts + 2 protocol names + 2 primitives).
const tlsInvariantCombinations = 174960

// tlsInvariantPart checks the findings of one algorithmName. Parts run in parallel, so each has
// its own counters and its own cache.
type tlsInvariantPart struct {
	t                        *testing.T
	alone                    map[aloneEntry]aloneReading
	combinations, violations int
}

// report counts a violation, and prints the first 20 of each part.
func (p *tlsInvariantPart) report(format string, args ...any) {
	p.t.Helper()
	p.violations++
	if p.violations <= 20 {
		p.t.Errorf(format, args...)
	}
}

// No TLS finding reads better, on either axis, than its worst entry read alone (an entry naming
// no key exchange bounds PQC only when none is stated), and Classify and AssetFromMetadata agree.
func TestTLSWorstPartBoundsEveryResult(t *testing.T) {
	t.Parallel()
	name := tlsInvariantValues[0]
	parts := make([]tlsInvariantPart, len(name.values))
	t.Run("parts", func(t *testing.T) { // returns when every parallel part has finished
		for i, v := range name.values {
			t.Run(cmp.Or(v, "no name"), func(t *testing.T) {
				t.Parallel()
				p := &parts[i]
				p.t, p.alone = t, map[aloneEntry]aloneReading{}
				p.walk(map[string]string{name.field: v}, 1)
			})
		}
	})
	combinations, violations := 0, 0
	for i := range parts {
		combinations += parts[i].combinations
		violations += parts[i].violations
	}
	if combinations != tlsInvariantCombinations {
		t.Errorf("%d combinations; want %d", combinations, tlsInvariantCombinations)
	}
	for _, a := range tlsInvariantAnchors {
		if got := tlsVerdictOf(a.finding); got != a.want {
			violations++
			t.Errorf("%v: %+v; want %+v", a.finding, got, a.want)
		}
	}
	t.Logf("%d combinations, %d violations", combinations, violations)
}

// walk gives m every value of the fields from the i-th on, and checks each finding.
func (p *tlsInvariantPart) walk(m map[string]string, i int) {
	if i < len(tlsInvariantValues) {
		for _, v := range tlsInvariantValues[i].values {
			m[tlsInvariantValues[i].field] = v
			p.walk(m, i+1)
		}
		return
	}
	for _, facts := range tlsInvariantFacts {
		// Facts, protocolName and algorithmPrimitive vary one at a time, to bound the run.
		if len(facts) > 0 && (m["algorithmPrimitive"] != "" || m["protocolName"] != "") ||
			m["protocolName"] != "" && m["algorithmPrimitive"] != "" {
			continue
		}
		p.combinations++
		finding := maps.Clone(facts)
		for k, v := range m {
			if v != "" {
				finding[k] = v
			}
		}
		p.check(finding)
	}
}

// check checks one finding against each of its entries read alone.
func (p *tlsInvariantPart) check(finding map[string]string) {
	got := checkFinding(finding, p.report)
	if !isTLSFinding(finding) {
		return
	}
	stated := slices.ContainsFunc(readTLS(finding), func(p tlsPart) bool { s, _ := p.keyExchange(); return s })
	for _, field := range tlsInvariantFields {
		for _, entry := range fieldEntries(field, finding[field]) {
			bare := aloneEntry{
				field: field, entry: entry, protocolType: cmp.Or(finding["protocolType"], "tls"),
				protocolName: finding["protocolName"], primitive: finding["algorithmPrimitive"],
			}
			one := bare
			one.keyLength, one.curve, one.classicalAlgorithm = finding["keyLength"], finding["curve"], finding["classicalAlgorithm"]
			// Both are read before the switched-off entries are left out: no entry may panic alone.
			part, bareReading := p.readAlone(&one), p.readAlone(&bare)
			if part.noAlgorithm {
				continue
			}
			if pqcRank[got.pqc] > pqcRank[part.pqc] && (!part.namesNone || !stated) {
				p.report("%v: PQC %s, more favorable than %s=%q alone (%s)", finding, got.pqc, field, entry, part.pqc)
			}
			// A finding missing a size or curve is bounded by the entry read without them.
			bound := part.classical
			if got.classical == ClassicalUnassessed && got.lacksFact {
				bound = bareReading.classical
			}
			if classicalRank[got.classical] < classicalRank[bound] {
				p.report("%v: classical %s, more favorable than %s=%q alone (%s)", finding, got.classical, field, entry, part.classical)
			}
			if part.identity && !got.identity {
				p.report("%v: %s=%q spells nothing known, and Missing lacks identity", finding, field, entry)
			}
		}
	}
}

// aloneEntry is one entry of a field and every other field it is read with.
type aloneEntry struct {
	field, entry, protocolType, protocolName, primitive string
	keyLength, curve, classicalAlgorithm                string
}

// aloneReading is what an entry gives when read alone.
type aloneReading struct {
	tlsVerdict
	// noAlgorithm is an entry switched off, or the protocol's own name: no algorithm in use.
	noAlgorithm bool
	// namesNone is an entry that names no key exchange.
	namesNone bool
}

// readAlone reads an entry alone, once per part.
func (p *tlsInvariantPart) readAlone(e *aloneEntry) aloneReading {
	r, seen := p.alone[*e]
	if !seen {
		m := md("protocolType", e.protocolType, "protocolName", e.protocolName, e.field, e.entry, "algorithmPrimitive", e.primitive,
			"keyLength", e.keyLength, "curve", e.curve, "classicalAlgorithm", e.classicalAlgorithm)
		maps.DeleteFunc(m, func(_, v string) bool { return v == "" })
		r = aloneReading{
			tlsVerdict:  tlsVerdictOf(m),
			noAlgorithm: strings.HasPrefix(e.entry, "!") || strings.HasPrefix(e.entry, "-") || mustTLS().protocolTypes[normalize(e.entry)],
			namesNone:   slices.ContainsFunc(readTLS(m), func(p tlsPart) bool { _, n := p.keyExchange(); return n }),
		}
		p.alone[*e] = r
	}
	return r
}

// checkFinding runs every entry point on one finding and checks that
// Classify and AssetFromMetadata agree.
func checkFinding(m map[string]string, report func(string, ...any)) tlsVerdict {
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
	return tlsVerdictBeside(m, status)
}
