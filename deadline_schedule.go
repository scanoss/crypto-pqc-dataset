// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"slices"
	"sync"
	"time"
)

// nistTransitionsID is the profile that holds NIST's dates by curve and size.
const nistTransitionsID = "nist-transitions"

func nistProfile() *profile {
	ps := mustProfiles()
	return &ps[slices.IndexFunc(ps, func(p profile) bool { return p.ID == nistTransitionsID })]
}

// scope is what the profile names: its families and, on any of them, its curves.
type scope struct{ families, curves map[string]bool }

var nistScope = sync.OnceValue(func() scope {
	s := scope{map[string]bool{}, map[string]bool{}}
	for i := range nistProfile().Rules {
		r := &nistProfile().Rules[i]
		for _, name := range r.Families {
			s.families[name] = true
		}
		for _, name := range r.Curves {
			s.curves[name] = true
		}
	}
	return s
})

// undated reports an algorithm or a scheme that NIST's page does not name.
func (s *statement) undated() bool { return s.unlisted || !nistScope().families[s.family] }

// schedule is the verdict of the rule that dates an asset, or of the earliest
// one that could, with inferred set and the facts it needed in Missing.
type schedule struct {
	Verdict
	inferred bool
}

// sooner orders schedules, a stated one before the same one inferred. Of two
// disallowed after the same day, one deprecated already comes first. Any other
// tie goes by what the schedule says, so the order of a list never matters.
func (s *schedule) sooner(t *schedule) bool {
	switch {
	case s.sameDates(t) && s.inferred != t.inferred:
		return t.inferred
	case s.sameDates(t):
		return cmp.Or(cmp.Compare(s.Clause, t.Clause), slices.Compare(s.Missing, t.Missing)) < 0
	case s.Outcome == Deprecated && t.Outcome == Deprecated && s.DisallowedAfter.Equal(t.DisallowedAfter):
		return s.DeprecatedAfter.IsZero() || (!t.DeprecatedAfter.IsZero() && s.DeprecatedAfter.Before(t.DeprecatedAfter))
	}
	return s.lessFavorable(&t.Verdict)
}

func (s *schedule) sameDates(t *schedule) bool {
	return s.Outcome == t.Outcome && s.DeprecatedAfter.Equal(t.DeprecatedAfter) && s.DisallowedAfter.Equal(t.DisallowedAfter)
}

func (s *schedule) deadline(p *profile) AssetDeadline {
	d := AssetDeadline{
		Deadline: Deadline{
			Source:          SourceNISTTransitions,
			DeprecatedAfter: yearOf(s.DeprecatedAfter),
			DisallowedAfter: yearOf(s.DisallowedAfter),
			Citation:        p.Title + " — " + s.Clause,
		},
		Status:   s.Outcome,
		Inferred: s.inferred,
		Missing:  slices.Clone(s.Missing),
		URL:      p.Citation,
	}
	if !s.DeprecatedAfter.IsZero() {
		d.Status = Approved // until then
	}
	return d
}

func yearOf(t time.Time) int {
	if t.IsZero() {
		return 0
	}
	return t.Year()
}

// schedule dates an asset with at most one known curve. An elliptic-curve key
// of known size and unknown curve is on a curve of that size, unless the
// profile names none.
func (p *profile) schedule(a *Asset) (schedule, bool) {
	if s, ok := p.earliest(a, true); ok {
		return s, true
	}
	return p.earliest(a, false)
}

// earliest gives the first rule that decides the asset or, when the asset
// lacks a fact, the soonest of the rules that could. An outright disallowed
// one counts only when no dated one could apply.
func (p *profile) earliest(a *Asset, bySize bool) (schedule, bool) {
	var best schedule
	found, useUnknown := false, false
	for i := range p.Rules {
		r := &p.Rules[i]
		if !r.namesFamily(a.Family) || (bySize && !r.fitsSize(a)) {
			continue
		}
		missing, holds := r.conditions(a)
		if !holds {
			continue
		}
		decided := len(missing) == 0
		if r.Scheme != "" && !decided {
			useUnknown = true // the key has its own dates, with the use missing
			continue
		}
		if s := p.scheduleOf(r, missing); !found || s.replaces(&best) {
			best, found = s, true
		}
		if decided {
			break
		}
	}
	if found && useUnknown && best.Outcome != Disallowed {
		best.infer(FactOperation)
	}
	return best, found
}

// replaces reports whether a rule that could apply dates the asset instead of
// an earlier one: the soonest does, and any dated one before a disallowed one.
func (s *schedule) replaces(best *schedule) bool {
	return s.Outcome != Disallowed && (best.Outcome == Disallowed || s.sooner(best))
}

func (p *profile) scheduleOf(r *rule, missing []Fact) schedule {
	return schedule{
		Verdict: Verdict{
			Profile: p.ID, Outcome: r.Outcome, Clause: r.Clause, Missing: missing,
			DeprecatedAfter: r.DeprecatedAfter, DisallowedAfter: r.DisallowedAfter,
		},
		inferred: len(missing) > 0,
	}
}

// fitsSize reports whether a rule on curves names one of the asset's key size;
// true when the size is unknown or the curve is known.
func (r *rule) fitsSize(a *Asset) bool {
	if len(r.Curves) == 0 || a.Curve.Name != "" || a.KeyBits == 0 {
		return true
	}
	return slices.ContainsFunc(r.Curves, func(name string) bool {
		c, _ := ResolveCurve(name)
		return c.Bits == a.KeyBits
	})
}

// hasSize reports whether a curve or a modulus NIST dates has the size.
func (p *profile) hasSize(a *Asset) bool {
	_, ok := p.earliest(a, true)
	return ok
}

// infer marks a schedule as the earliest that could apply for want of a fact.
func (s *schedule) infer(missing Fact) {
	s.inferred = true
	if !slices.Contains(s.Missing, missing) {
		s.Missing = append(slices.Clone(s.Missing), missing)
		slices.Sort(s.Missing)
	}
}
