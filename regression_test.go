// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// alarm orders statuses from least to most alarming; unassessed is above
// hybrid because an unknown algorithm may be the vulnerable one.
var alarm = map[Status]int{NotApplicable: 0, Safe: 1, Hybrid: 2, Unassessed: 3, Vulnerable: 4}

// lessAlarmingThanV140 lists every name that classifies as less alarming
// than v1.4.0 did, with its family now. Each holds a newly listed hybrid
// spelling as the whole name or as a whole separator-bounded part beside
// only hashes, numbers or unknown words; v1.4.0 left them unassessed.
var lessAlarmingThanV140 = map[string]string{
	"MLKEM1024NISTP384-SHA384":         "SecP384r1MLKEM1024",
	"TLS_mlkem1024nistp384-sha384":     "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384":         "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-1024":    "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-2048":    "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-256":     "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-384":     "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-768":     "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-87":      "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-SHA-384": "SecP384r1MLKEM1024",
	"mlkem1024nistp384-sha384-SHA256":  "SecP384r1MLKEM1024",
	"mlkem1024nistp384_sha384":         "SecP384r1MLKEM1024",
	"mlkem1024nistp384sha384":          "SecP384r1MLKEM1024",
	"ssh-mlkem1024nistp384-sha384":     "SecP384r1MLKEM1024",
	"sshmldsa44ed25519":                "Composite-ML-DSA",
	"sshmldsa44ed25519@openssh.com":    "Composite-ML-DSA",
	"sshmldsa44es256":                  "Composite-ML-DSA",
	"sshmldsa65ed25519":                "Composite-ML-DSA",
	"sshmldsa65es256":                  "Composite-ML-DSA",
	"sshmldsa87ed448":                  "Composite-ML-DSA",
	"sshmldsa87es384":                  "Composite-ML-DSA",
	"sshmldsa87p384":                   "Composite-ML-DSA",
}

// No name becomes less alarming than v1.4.0 said, except the names listed
// above. testdata/classify-v1.4.0.tsv holds v1.4.0's Classify output for
// 11,134 algorithm names: every curated spelling, its compounds with other
// spellings, and the names the Earnie scan corpus carries.
func TestNoNameBecomesLessAlarmingThanV140(t *testing.T) {
	f, err := os.Open("testdata/classify-v1.4.0.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 3 {
			t.Fatalf("malformed row %q", line)
		}
		name, was := cols[0], Status(cols[2])
		got, ok := Classify(map[string]string{"algorithmName": name})
		now := got.PQCStatus
		if !ok {
			now = Unassessed
		}
		if alarm[now] >= alarm[was] {
			continue
		}
		seen[name] = true
		if want, listed := lessAlarmingThanV140[name]; !listed || want != got.Name {
			t.Errorf("%q: v1.4.0 %s %s, now %s %s; less alarming and not listed", name, cols[1], was, got.Name, now)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	for name := range lessAlarmingThanV140 {
		if !seen[name] {
			t.Errorf("%q is listed but no longer less alarming; remove it", name)
		}
	}
}
