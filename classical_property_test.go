// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"testing"
)

// corpusNames are the 11,000-odd names of the v1.4.0 regression corpus and
// the names the curve tests use.
func corpusNames(t *testing.T) []string {
	t.Helper()
	return append(testNames(t, "testdata/classify-v1.4.0.tsv"), testNames(t, "testdata/curve-neighbours.txt")...)
}

// Over every corpus name the assessment is well formed: cited when broken or deprecated, and
// naming a family or suite property whenever ok and no word is unknown.
func TestClassicalAssessmentShape(t *testing.T) {
	t.Parallel()
	statuses := map[ClassicalStatus]bool{ClassicalBroken: true, ClassicalDeprecated: true, ClassicalAcceptable: true, ClassicalUnassessed: true}
	for _, name := range corpusNames(t) {
		m := map[string]string{"algorithmName": name}
		a, ok := ClassifyClassical(m)
		_, classified := Classify(m)
		cited := a.Status == ClassicalBroken || a.Status == ClassicalDeprecated
		switch {
		case ok != classified:
			t.Errorf("%q: ClassifyClassical ok %v, Classify ok %v", name, ok, classified)
		case !statuses[a.Status]:
			t.Errorf("%q: status %q", name, a.Status)
		case cited != (len(a.Citations) > 0):
			t.Errorf("%q: %s with %d citations", name, a.Status, len(a.Citations))
		case a.Status == ClassicalAcceptable && len(a.Missing) > 0:
			t.Errorf("%q: acceptable but missing %v", name, a.Missing)
		case ok && a.Reason == "":
			t.Errorf("%q: %s without a reason", name, a.Status)
		case ok && a.Family == "" && a.Component == "" && !slices.Contains(a.Missing, FactIdentity):
			t.Errorf("%q: no family, no component and no unknown word", name)
		}
	}
}

// A broken algorithm is never hidden: whatever else a finding names, an own
// field that names MD5 makes it broken.
func TestClassicalBrokenPartIsNeverHidden(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		if _, ok := Classify(map[string]string{"algorithmName": name}); !ok {
			continue
		}
		a, _ := ClassifyClassical(map[string]string{"algorithmName": name, "materialAlgorithm": "MD5"})
		if a.Status != ClassicalBroken {
			t.Errorf("%q beside MD5 = %s %s", name, a.Status, a.Family)
		}
	}
}

// No key size, no acceptable RSA; a key below 2048 bits makes an RSA name at
// least deprecated unless the name disagrees with it.
func TestClassicalRSANeedsItsKeySize(t *testing.T) {
	t.Parallel()
	for _, name := range corpusNames(t) {
		f, ok := Classify(map[string]string{"algorithmName": name})
		if !ok || f.Name != "RSA" {
			continue
		}
		if a, _ := ClassifyClassical(map[string]string{"algorithmName": name}); a.Status == ClassicalAcceptable {
			t.Errorf("%q: acceptable RSA without a key size", name)
		}
		a, _ := ClassifyClassical(map[string]string{"algorithmName": name, "keyLength": "1024"})
		if classicalRank[a.Status] < classicalRank[ClassicalDeprecated] && !slices.Contains(a.Missing, FactKeyBits) {
			t.Errorf("%q with a 1024-bit key = %s %v", name, a.Status, a.Missing)
		}
	}
}

// An acceptable elliptic-curve finding states a curve of 224 bits or more.
func TestClassicalECAcceptableOnlyOnAKnownCurve(t *testing.T) {
	t.Parallel()
	ec := map[string]bool{"ECDSA": true, "ECDH": true, "EC": true, "MQV": true, "ECIES": true, "Schnorr": true}
	for _, name := range corpusNames(t) {
		m := map[string]string{"algorithmName": name}
		a, ok := ClassifyClassical(m)
		if !ok || a.Status != ClassicalAcceptable {
			continue
		}
		for _, p := range algorithmParts(m, mustClassical()) {
			if !ec[p.family.Name] {
				continue
			}
			asset, _ := AssetFromMetadata(m)
			if c := (&classicalFacts{asset: asset}).curve(&p); c.Bits < 224 {
				t.Errorf("%q: acceptable, but %s (%q) has curve %q", name, p.family.Name, p.run, c.Name)
			}
		}
	}
}
