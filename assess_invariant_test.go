// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// testNames reads one name per line, or the first column of a TSV.
func testNames(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var names []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" && !strings.HasPrefix(line, "#") {
			names = append(names, strings.SplitN(line, "\t", 2)[0])
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

// curvesNamed lists the distinct registry curves whose spelling is a whole
// run of the name's parts, after dropping every run that spells a hybrid.
func curvesNamed(name string) []string {
	spellings := map[string]string{}
	for _, c := range Curves() {
		for _, s := range c.spellings() {
			spellings[normalize(s)] = c.Name
		}
	}
	parts := splitName(name)
	keep := make([]bool, len(parts))
	for i := range keep {
		keep[i] = true
	}
	for i := range parts {
		for j := len(parts); j > i; j-- {
			if f, _, ok := Resolve(strings.Join(parts[i:j], "-")); ok && f.PQCStatus == Hybrid {
				for k := i; k < j; k++ {
					keep[k] = false
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for i := range parts {
		for j := i + 1; j <= len(parts); j++ {
			if !keep[j-1] {
				break
			}
			if !keep[i] {
				continue
			}
			if c, ok := spellings[normalize(strings.Join(parts[i:j], "-"))]; ok && !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// An elliptic-curve algorithm is approved on a curve only when the name
// itself names exactly that one curve, outside any hybrid spelling: a
// neighboring hybrid never lends its curve, and two curves are no curve.
func TestNoECApprovalOnABorrowedOrAmbiguousCurve(t *testing.T) {
	t.Parallel()
	names := append(testNames(t, "testdata/classify-v1.4.0.tsv"), testNames(t, "testdata/curve-neighbours.txt")...)
	ec := map[string]bool{"ECDSA": true, "ECDH": true, "EC": true, "EdDSA": true}
	for _, name := range names {
		a, ok := AssetFromMetadata(map[string]string{"algorithmName": name})
		if !ok || !ec[a.Family.Name] {
			continue
		}
		for _, v := range Assess(a) {
			if v.Outcome != Approved || (a.Family.Name == "EdDSA" && v.Profile == "nist-sp800-131a-r3") {
				continue
			}
			if named := curvesNamed(name); len(named) != 1 || named[0] != a.Curve.Name {
				t.Errorf("%q: %s approves %s on curve %q; the name names %v outside hybrid spellings", name, v.Profile, a.Family.Name, a.Curve.Name, named)
			}
		}
	}
}
