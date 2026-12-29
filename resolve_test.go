// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// A trailing number is a parameter only when what precedes it is a family that
// takes one; digits that belong to the name stay in the name.
func TestResolveSplitsTheParameter(t *testing.T) {
	for _, tt := range []struct {
		spelling  string
		family    string
		parameter int
	}{
		{"AES256", "AES", 256},
		{"RSA-2048", "RSA", 2048},
		{"ML-KEM-768", "ML-KEM", 768},
		{"SM4-128", "SM4", 128},
		{"BLAKE2-256", "BLAKE2", 256},
		{"CAST5-128", "CAST5", 128},
		{"3DES-168", "3DES", 168},
		{"SHA-2-256", "SHA-2", 256},
		{"MD5", "MD5", 0},
		{"3DES", "3DES", 0},
	} {
		f, parameter, ok := Resolve(tt.spelling)
		if !ok || f.Name != tt.family || parameter != tt.parameter {
			t.Errorf("Resolve(%q) = %s, %d, %v; want %s, %d", tt.spelling, f.Name, parameter, ok, tt.family, tt.parameter)
		}
	}
	// RIPEMD-160 takes no parameter, so RIPEMD-128 is a different algorithm.
	if f, _, ok := Resolve("RIPEMD-128"); ok {
		t.Errorf("RIPEMD-128 resolved to %s", f.Name)
	}
}

// A long run of digits after a stem that is no family resolves in linear time.
func TestResolveLongDigitRunStaysFast(t *testing.T) {
	for _, spelling := range []string{"QQ" + strings.Repeat("7", 1<<20), strings.Repeat("9", 1<<20)} {
		start := time.Now()
		if f, _, ok := Resolve(spelling); ok {
			t.Errorf("a %d-character spelling resolved to %s", len(spelling), f.Name)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("a %d-character spelling took %s", len(spelling), elapsed)
		}
	}
}

// resolveEveryCut is Resolve trying every cut, the unbounded scan it replaced.
func resolveEveryCut(spelling string) (Family, int, bool) {
	d := mustLoad()
	token := normalize(spelling)
	if family, found := d.index[token]; found {
		return family.clone(), 0, true
	}
	start := len(token)
	for start > minStem && isDigit(token[start-1]) {
		start--
	}
	for cut := start; cut < len(token); cut++ {
		family, found := d.index[token[:cut]]
		if !found || !family.TakesParameter {
			continue
		}
		n, err := strconv.Atoi(token[cut:])
		if err != nil || n <= 0 {
			return Family{}, 0, false
		}
		return family.clone(), n, true
	}
	return Family{}, 0, false
}

// Bounding the scan changes no result.
func TestResolveMatchesTheUnboundedScan(t *testing.T) {
	suffixes := []string{"", "0", "1", "7", "00", "20", "56", "128", "160", "256", "2048", "04096", "99999999999999999999", strings.Repeat("3", 64)}
	stems := []string{"", "Q", "QQ", "SM", "DH", "X"}
	families := Families()
	for i := range families {
		stems = append(append(stems, families[i].Name), families[i].Aliases...)
	}
	checked := 0
	for _, stem := range stems {
		for _, sep := range []string{"", "-", "_"} {
			for _, suffix := range suffixes {
				spelling := stem + sep + suffix
				f, n, ok := Resolve(spelling)
				wf, wn, wok := resolveEveryCut(spelling)
				if f.Name != wf.Name || n != wn || ok != wok {
					t.Errorf("Resolve(%q) = %s, %d, %v; the unbounded scan gives %s, %d, %v", spelling, f.Name, n, ok, wf.Name, wn, wok)
				}
				checked++
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d spellings checked", checked)
	}
}
