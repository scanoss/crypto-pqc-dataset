// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
)

// NISTDeadline needs more than an asset's public facts: which algorithms the
// metadata states, and which facts belong to which. One rule holds: a date is
// certain only when every fact behind it belongs to the algorithm it dates and
// can be that algorithm's. A fact that fits several algorithms, contradicts one
// or fits none makes the date the earliest the stated algorithm can have,
// inferred. A fact never changes which algorithm is dated.
//
// readDates works in steps, a file each:
//
//	deadline_reader.go    finds the names and the TLS entries that count
//	deadline_entry.go     one name becomes statements, with the facts it spells
//	deadline_labels.go    names of one algorithm become one statement
//	deadline_facts.go     the other fields' facts go to the statement they fit
//
// deadline_schedule.go then dates the statements. deadline_curves.go and
// deadline_rsa.go hold what the steps know of curve spellings and RSA schemes.

// finding is what the metadata states: algorithms in use, hybrids and the key
// sizes of the ciphers beside them.
type finding struct {
	algorithms []statement
	hybrids    []namedHybrid
	cipherBits []int
	// safe is set when a field names the asset after a quantum-safe algorithm.
	safe bool
}

// namedHybrid is a hybrid a field names, which has no date of its own.
type namedHybrid struct {
	family          Family
	field, spelling string
}

// nameField is the metadata field with the finding's own spelling, and
// parameterField the one with its parameter set.
const (
	nameField      = "algorithmName"
	parameterField = "algorithmParameterSetIdentifier"
)

// readDates reads the metadata of an asset of family f. tls are the parts of a
// TLS finding, nil on any other; curves are its fieldCurves, which the parts of
// a list share.
func readDates(metadata map[string]string, f Family, tls []tlsPart, curves []string) []statement {
	var in finding
	if tls != nil {
		in.readTLS(tls)
	} else {
		in.readFields(metadata, f)
	}
	if len(in.algorithms) == 0 && len(in.hybrids) == 0 && f.PQCStatus == Vulnerable {
		in.algorithms = []statement{{family: f.Name}}
	}
	in.mergeLabels()
	in.attachCurves(curves)
	in.attachGroups(groupsIn(metadata[parameterField]))
	in.attachSizes(metadata)
	in.attachPadding(metadata)
	return in.algorithms
}

// readFields reads the asset's own names, and a certificate's signature
// algorithm when the family comes from there.
func (in *finding) readFields(metadata map[string]string, f Family) {
	own := map[string]string{"classicalAlgorithm": metadata["classicalAlgorithm"]}
	for _, key := range ownNames {
		own[key] = metadata[key]
	}
	keys := ownNames
	if o, ok := familyOf(own); !ok || o.Name != f.Name {
		keys = familySources
	}
	for _, key := range keys {
		names := alternativesIn(metadata[key])
		for _, name := range names {
			in.readEntry(key, name, partsNamed(name), len(names) == 1)
		}
	}
}

// alternativesIn splits a name into the algorithms it lists. A slash separates
// two of them in "RSA/EC", but not in "RSA/ECB/PKCS1Padding".
func alternativesIn(name string) []string {
	entries := algorithmsIn(name)
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		words := strings.Split(entry, "/")
		if slices.ContainsFunc(words, func(w string) bool { return StatusOf(w) != Vulnerable }) {
			words = []string{entry}
		}
		out = append(out, words...)
	}
	return out
}

// readTLS reads the entries of a TLS finding that are in use.
func (in *finding) readTLS(parts []tlsPart) {
	entries := map[string]int{}
	for i := range parts {
		entries[parts[i].field]++
	}
	for i := range parts {
		p := &parts[i]
		alone := entries[p.field] == 1
		switch r := p.reading.(type) {
		case suiteReading:
			in.readEntry(p.field, p.spelling, partsOfSuite(r.components), false)
		case algorithmReading:
			in.readEntry(p.field, p.spelling, r.parts, alone)
		case unknownReading: // may be a curve no family has as an alias
			in.readEntry(p.field, p.spelling, nil, alone)
		}
	}
}
