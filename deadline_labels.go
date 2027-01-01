// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"slices"
	"strings"
)

// The fields of one finding often name its algorithm twice, as a family and as
// a spelling. This file makes one statement of them.

// mergeLabels makes one algorithm of the labels that name the same one ("RSA"
// and "RSA-2048"), and drops a label that another field spells out, a broad one
// beside a specific name and the classical label of a hybrid. Labels left that
// name different algorithms are in doubt, and a repeated algorithm counts once.
func (in *finding) mergeLabels() {
	for i := 0; i < len(in.algorithms); i++ {
		s := &in.algorithms[i]
		if s.label && (in.mergeLabel(i) || in.isBroad(s) || in.isHalf(s)) {
			in.drop(i)
			i--
		}
	}
	in.doubtLabels()
	seen := map[string]bool{}
	in.algorithms = slices.DeleteFunc(in.algorithms, func(s statement) bool {
		s.field, s.label = "", false
		key := fmt.Sprint(s)
		again := seen[key]
		seen[key] = true
		return again
	})
}

// doubtLabels marks labels that name the asset after different algorithms: one
// of them is wrong.
func (in *finding) doubtLabels() {
	var labels []*statement
	families := map[string]bool{}
	for i := range in.algorithms {
		if s := &in.algorithms[i]; s.label && !s.closed {
			labels = append(labels, s)
			families[s.family] = true
		}
	}
	if len(families) > 1 || in.safe {
		for _, s := range labels {
			s.doubt = append(s.doubt, FactIdentity)
		}
	}
}

// mergeLabel reports whether other fields say all that label i does.
func (in *finding) mergeLabel(i int) bool {
	s := &in.algorithms[i]
	same, curves, others := in.beside(s)
	if !s.bare() {
		if len(same) != 1 || !same[0].label {
			return false
		}
		same[0].merge(s)
		return true
	}
	if s.family == familyEC {
		return len(same) > 0 || others
	}
	if s.onCurve() {
		for _, t := range curves {
			t.family = s.family
		}
		same = append(same, curves...)
	}
	return len(same) > 0
}

// beside lists the algorithms of other fields that can be the one s labels: of
// its family, and keys that only name a curve. others is set when a different
// algorithm on curves is among them.
func (in *finding) beside(s *statement) (same, curves []*statement, others bool) {
	for j := range in.algorithms {
		t := &in.algorithms[j]
		if t.field == s.field {
			continue
		}
		switch {
		case t.family == s.family, t.group && s.family == familyDH && !s.finite:
			same = append(same, t)
		case t.family == familyEC:
			curves = append(curves, t)
		default:
			others = others || t.onCurve()
		}
	}
	return same, curves, others
}

// isBroad reports a label that files the asset under a well-known algorithm when
// another field names a specific one NIST does not date: SM2 under ECDSA.
func (in *finding) isBroad(s *statement) bool {
	return s.bare() && !s.undated() && slices.ContainsFunc(in.algorithms, func(t statement) bool {
		return t.label && t.field != s.field && t.undated()
	})
}

// isHalf reports a label that only names the classical half of a hybrid in
// another field. An algorithm listed beside a hybrid is a fallback instead, and
// so is one on another curve or of another kind.
func (in *finding) isHalf(s *statement) bool {
	if s.field == nameField {
		return false
	}
	signs := s.family == familyECDSA || s.family == familyEdDSA || s.family == familyRSA
	return slices.ContainsFunc(in.hybrids, func(h namedHybrid) bool {
		onOther := slices.ContainsFunc(s.curves, func(c string) bool { return c != h.family.Curve })
		hybridSigns := strings.Contains(normalize(h.family.Name+h.spelling), "DSA")
		return !onOther && (hybridSigns || !signs)
	})
}
