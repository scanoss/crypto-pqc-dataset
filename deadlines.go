// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// AssetDeadline is one source's schedule for one asset, by its own curve or
// key size where the source dates those.
type AssetDeadline struct {
	// Deadline holds the years as Family.Deadlines does: each is the last year
	// before the change, so DisallowedAfter 2027 is disallowed from January 1,
	// 2028. A year is 0 when the source gives none, also when the change has
	// already happened: Status tells the two apart.
	Deadline
	// Status is what the source says until the first of those years passes:
	// Approved, Deprecated (already, with no DeprecatedAfter) or Disallowed
	// (already, with no year at all). It is empty on a source that sets only a
	// year to migrate by, as CNSA 2.0.
	Status Outcome
	// Inferred is set when the asset does not state the facts in Missing, or
	// states them for no one algorithm, so this is the earliest schedule that
	// could apply, not the asset's own.
	Inferred bool
	Missing  []Fact
	// URL is the page of the source, when the dataset has one.
	URL string
}

// EarliestYear is the first year the source sets, whatever the milestone;
// false when it sets none, as on an algorithm already disallowed.
func (d *AssetDeadline) EarliestYear() (int, bool) {
	year := 0
	for _, y := range []int{d.DeprecatedAfter, d.DisallowedAfter, d.MigrateBy} {
		if y != 0 && (year == 0 || y < year) {
			year = y
		}
	}
	return year, year != 0
}

// nistTransitionsID is the profile that holds NIST's dates by curve and size.
const nistTransitionsID = "nist-transitions"

// NISTDeadline gives NIST's current schedule for new use (signing, starting a
// key establishment) of a quantum-vulnerable asset, by its curve, group or
// key size. Verifying and recomputing keys for data already protected stay
// allowed as legacy use.
//
// An asset that does not state the fact that decides, or states one that
// disagrees with another or that its algorithm cannot have, gets the earliest
// schedule the algorithm can have, with Inferred set; that is never "already disallowed" only because the key could be a weak
// one. An asset that holds several algorithms (see Asset.Parts) gets the
// soonest of theirs.
//
// It is false when NIST's page gives the asset no date: an algorithm or a
// known curve the page does not name, such as X25519 or secp256k1, or an
// asset that is not quantum-vulnerable, such as a hybrid. An unknown curve or
// size is never the reason.
//
//nolint:gocritic // Asset is passed by value everywhere else in the package.
func NISTDeadline(asset Asset) (AssetDeadline, bool) {
	ps := mustProfiles()
	p := &ps[slices.IndexFunc(ps, func(p profile) bool { return p.ID == nistTransitionsID })]
	best, found := p.dateOf(&asset)
	if !found {
		return AssetDeadline{}, false
	}
	return best.deadline(p), true
}

// DeadlinesOf gives every source's current schedule for an asset, the soonest
// first: NISTDeadline and the deadlines of its family, without NIST IR 8547's,
// which NIST's page supersedes. It is empty when no source dates the asset.
//
//nolint:gocritic // see NISTDeadline
func DeadlinesOf(asset Asset) []AssetDeadline {
	var out []AssetDeadline
	if d, ok := NISTDeadline(asset); ok {
		out = append(out, d)
	}
	for _, d := range asset.Family.Deadlines {
		if d.Source != SourceNISTIR8547 {
			out = append(out, AssetDeadline{Deadline: d})
		}
	}
	slices.SortStableFunc(out, func(a, b AssetDeadline) int {
		// An already disallowed algorithm has no year, and 0 sorts first.
		x, _ := a.EarliestYear()
		y, _ := b.EarliestYear()
		return cmp.Compare(x, y)
	})
	return out
}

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

// minGroupBits is the size of the smallest finite-field group; no curve has
// one as large.
const minGroupBits = 768

// fitsSize reports whether a rule on curves names one of the asset's key
// size, or a rule on groups can have one; true when the size is unknown or
// the curve is known.
func (r *rule) fitsSize(a *Asset) bool {
	if len(r.DHGroups) > 0 && a.KeyBits > 0 {
		return a.KeyBits >= minGroupBits
	}
	if len(r.Curves) == 0 || a.Curve.Name != "" || a.KeyBits == 0 {
		return true
	}
	return slices.ContainsFunc(r.Curves, func(name string) bool {
		c, _ := ResolveCurve(name)
		return c.Bits == a.KeyBits
	})
}

// certificateNames name the algorithm of a certificate's signature.
var certificateNames = []string{"certificateAlgorithm", "signatureAlgorithm"}

// ecpGroups are the IKE group numbers of the other NIST curves (RFC 5114). They
// are DH aliases to the rest of the package, so only the dates read them.
var ecpGroups = map[string]string{"DH25": "nist/P-192", "DH26": "nist/P-224"}

// curvesSpelled lists the curves names spell, whole, in a compound or a list,
// as an IKE group number ("DH31" is X25519) or as an object identifier. The
// curve of a hybrid is left out: it is no fact about the classical algorithm
// beside it.
func curvesSpelled(names ...string) []string {
	d := mustLoad()
	var out []string
	for _, name := range names {
		for _, entry := range listSeparators.Split(name, -1) {
			if curve := curveOIDs[strings.TrimSpace(entry)]; curve != "" {
				out = append(out, curve)
				continue
			}
			plain, _, rest := d.curveRuns(splitName(entry))
			for _, c := range plain {
				out = append(out, c.Name)
			}
			for _, part := range rest {
				token := normalize(part)
				if curve := cmp.Or(ikeCurves[token], ecpGroups[token]); curve != "" {
					out = append(out, curve)
				}
			}
		}
	}
	return distinct(out)
}
