// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
)

// shapeCorpus is a file of metadata shapes with the dates each must get. The
// header of testdata/nist-shapes.json says how the values were decided.
type shapeCorpus struct {
	Groups []struct {
		Class     string              `json:"class"`
		Reason    string              `json:"reason"`
		Undecided bool                `json:"undecided"`
		Pending   string              `json:"pending"`
		Expected  shapeDates          `json:"expected"`
		Metadata  []map[string]string `json:"metadata"`
	} `json:"groups"`
}

// shapeDates is all a consumer reads of a finding's NIST date.
type shapeDates struct {
	Dated             bool    `json:"dated"`
	Status            Outcome `json:"status"`
	DeprecatedAfter   int     `json:"deprecated_after"`
	DisallowedAfter   int     `json:"disallowed_after"`
	Inferred          bool    `json:"inferred"`
	Missing           []Fact  `json:"missing"`
	AlreadyDisallowed bool    `json:"already_disallowed"`
	PriorityYear      int     `json:"priority_year"`
}

// shapeDatesOf reads a shape as a consumer does.
func shapeDatesOf(metadata map[string]string) shapeDates {
	a, ok := AssetFromMetadata(metadata)
	if !ok {
		return shapeDates{}
	}
	d, dated := NISTDeadline(a)
	p, _ := MigrationPriority(Finding{Status: a.Family.PQCStatus, Family: a.Family.Name, Asset: &a}, Migration{}, ReachabilityReachable)
	return shapeDates{dated, d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Inferred, d.Missing, p.AlreadyDisallowed, p.DeadlineYear}
}

// Every shape scanners emit gets the date NIST's catalog gives it. To add
// shapes, add a group: the test reads whatever the file holds.
func TestNISTDeadlineOfScannerShapes(t *testing.T) {
	b, err := os.ReadFile("testdata/nist-shapes.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus shapeCorpus
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for i := range corpus.Groups {
		g := &corpus.Groups[i]
		if g.Undecided {
			continue
		}
		slices.Sort(g.Expected.Missing)
		for _, m := range g.Metadata {
			checked++
			got := shapeDatesOf(m)
			matches := reflect.DeepEqual(got, g.Expected)
			switch {
			case g.Pending == "" && !matches:
				t.Errorf("%s: %v\n got %+v\nwant %+v\n%s", g.Class, m, got, g.Expected, g.Reason)
			case g.Pending != "" && matches:
				t.Errorf("%s: %v gives the expected result now: remove its pending note", g.Class, m)
			}
		}
	}
	if checked < 1000 {
		t.Errorf("only %d shapes checked", checked)
	}
}
