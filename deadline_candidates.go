// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
)

// A statement whose facts disagree can be several assets. This file lists them
// and takes the soonest of their schedules.

// datesRead is what AssetFromMetadata read for NISTDeadline.
type datesRead struct {
	algorithms []statement
	// facts are the public facts of the asset and its parts when it was read: an
	// asset whose caller changed one is dated by its public fields.
	facts []datedFacts
}

type datedFacts struct {
	family, curve, group string
	bits, parts          int
	dates                *datesRead // of a part
}

func factsNow(a *Asset) []datedFacts {
	out := make([]datedFacts, 0, len(a.Parts)+1)
	out = append(out, datedFacts{a.Family.Name, a.Curve.Name, a.DHGroup.Name, a.KeyBits, len(a.Parts), nil})
	for i := range a.Parts {
		p := &a.Parts[i]
		out = append(out, datedFacts{p.Family.Name, p.Curve.Name, p.DHGroup.Name, p.KeyBits, len(p.Parts), p.dates})
	}
	return out
}

// dateOf dates an asset and its parts: by what AssetFromMetadata read for the
// whole asset or, on one a caller built or changed, by the public fields.
func (p *profile) dateOf(a *Asset) (best schedule, found bool) {
	add := func(s schedule, ok bool) {
		if ok && (!found || s.sooner(&best)) {
			best, found = s, true
		}
	}
	if a.dates != nil && slices.Equal(a.dates.facts, factsNow(a)) {
		for i := range a.dates.algorithms {
			add(p.soonest(&a.dates.algorithms[i]))
		}
		return best, found
	}
	if a.Family.PQCStatus == Vulnerable {
		s := statementOfAsset(a)
		add(p.soonest(&s))
	}
	for i := range a.Parts {
		add(p.dateOf(&a.Parts[i]))
	}
	return best, found
}

// statementOfAsset reads the public facts of an asset a caller built or
// changed by the same rule as metadata.
func statementOfAsset(a *Asset) statement {
	in := finding{algorithms: []statement{{family: a.Family.Name}}}
	s := &in.algorithms[0]
	switch {
	case a.DHGroup.Name == "":
	case s.family == familyDH || s.family == familyMQV:
		s.groups = []string{a.DHGroup.Name}
	default:
		in.doubtAll(FactIdentity)
	}
	if a.Curve.Name != "" {
		in.attachCurves([]string{a.Curve.Name})
	}
	in.attachSize(a.KeyBits)
	s.rsa = rsaEvidence{
		pkcs1:    a.scheme == schemePKCS1 || a.scheme == schemePKCS1Encryption,
		encrypts: a.scheme == schemePKCS1Encryption,
		x931:     a.scheme == schemeX931,
	}
	return *s
}

// candidates lists the assets the algorithm can be, one for each value its
// facts can have, and what is unknown when they are several.
func (s *statement) candidates(p *profile) (out []Asset, doubt []Fact) {
	f, _, _ := Resolve(s.family)
	doubt = slices.Clone(s.doubt)
	known := statement{groups: s.groups}
	unknownCurve := false
	for _, name := range distinct(s.curves) {
		if name == "" || !s.canUse(name) {
			unknownCurve = true
			continue
		}
		known.curves = append(known.curves, name)
		out = append(out, Asset{Family: f, Curve: curveNamed(name)})
	}
	for _, name := range distinct(s.groups) {
		g, _ := ResolveDHGroup(name)
		out = append(out, Asset{Family: f, DHGroup: g, KeyBits: g.Bits})
	}
	stated := len(out)
	sizes, stray := s.otherSizes(p, &known, stated > 0)
	for _, n := range sizes {
		out = append(out, Asset{Family: f, KeyBits: n})
	}
	if stray {
		doubt = append(doubt, FactKeyBits)
	}
	if len(out) == 0 || unknownCurve {
		out = append(out, Asset{Family: f})
	}
	if len(s.named) > 0 && len(s.sizes) == 0 {
		doubt = append(doubt, FactKeyBits) // only the name gives the size
	}
	if unknownCurve || len(out) > 1 {
		doubt = append(doubt, s.disputed())
	}
	return out, doubt
}

// otherSizes lists the sizes of the algorithm that its curves and groups do not
// have. stray is set for one no other curve or group has either, which dates
// nothing. On a curve NIST does not date, no size brings a date back.
func (s *statement) otherSizes(p *profile, known *statement, stated bool) (sizes []int, stray bool) {
	if len(known.curves) > 0 && !slices.ContainsFunc(known.curves, func(name string) bool { return nistScope().curves[name] }) {
		return nil, false
	}
	f, _, _ := Resolve(s.family)
	for _, n := range distinct(slices.Concat(s.sizes, s.named)) {
		switch {
		case known.hasSize(n):
		case stated && !p.hasSize(&Asset{Family: f, KeyBits: n}):
			stray = true
		default:
			sizes = append(sizes, n)
		}
	}
	return sizes, stray
}

// disputed is the fact that several candidates of the algorithm differ in.
func (s *statement) disputed() Fact {
	switch {
	case len(s.curves) > 0:
		return FactCurve
	case len(s.groups) > 0:
		return FactDHGroup
	}
	return FactKeyBits
}

// soonest dates one algorithm: by its facts when they are certain, or by the
// soonest schedule they support, inferred.
func (p *profile) soonest(s *statement) (best schedule, found bool) {
	if s.undated() {
		return best, false
	}
	assets, doubt := s.candidates(p)
	schemes := []rsaScheme{""}
	if s.family == familyRSA {
		schemes = s.rsa.schemes()
	}
	if len(schemes) > 1 {
		doubt = append(doubt, FactOperation)
	}
	for _, scheme := range schemes {
		plain := Asset{Family: assets[0].Family, scheme: scheme}
		if d, ok := p.schedule(&plain); ok && !d.inferred { // disallowed whatever its size
			doubt = slices.DeleteFunc(doubt, func(f Fact) bool { return f == FactKeyBits })
		}
		for i := range assets {
			one := assets[i]
			one.scheme = scheme
			if d, ok := p.schedule(&one); ok && (!found || d.sooner(&best)) {
				best, found = d, true
			}
		}
	}
	for _, f := range doubt {
		best.infer(f) // on no schedule it changes nothing
	}
	return best, found
}
