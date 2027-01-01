// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"slices"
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
	// Inferred is set when the asset does not state the facts in Missing, so
	// this is the earliest schedule that could apply, not the asset's own.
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
// An asset that does not state the fact that decides gets the earliest
// schedule that could apply, with Inferred set; that is never "already
// disallowed" only because the key could be a weak one. An asset that holds
// several algorithms (see Asset.Parts) gets the soonest of theirs.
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
	best, found := p.soonestByCurve(&asset)
	for i := range asset.Parts {
		if s, ok := p.soonestByCurve(&asset.Parts[i]); ok && (!found || s.sooner(&best)) {
			best, found = s, true
		}
	}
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

// sooner orders schedules, a stated one before the same one inferred.
func (s *schedule) sooner(t *schedule) bool {
	if s.sameDates(t) {
		return t.inferred && !s.inferred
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

// soonestByCurve dates an asset by each curve its fields state. Several that
// do not share one schedule leave the asset's own curve unknown, but it is one
// of them: the soonest is inferred from those alone.
func (p *profile) soonestByCurve(a *Asset) (schedule, bool) {
	if a.Family.PQCStatus != Vulnerable {
		return schedule{}, false
	}
	if a.Curve.Name != "" || len(a.curves) == 0 {
		return p.schedule(a)
	}
	var best schedule
	found, differ := false, false
	for i, name := range a.curves {
		one := *a
		one.Curve, _ = ResolveCurve(name)
		s, ok := p.schedule(&one)
		differ = differ || (i > 0 && (ok != found || (ok && !s.sameDates(&best))))
		if ok && (!found || s.sooner(&best)) {
			best, found = s, true
		}
	}
	if found && differ && !best.inferred {
		best.inferred, best.Missing = true, []Fact{FactCurve}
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
	found := false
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
		s := schedule{
			Verdict: Verdict{
				Profile: p.ID, Outcome: r.Outcome, Clause: r.Clause, Missing: missing,
				DeprecatedAfter: r.DeprecatedAfter, DisallowedAfter: r.DisallowedAfter,
			},
			inferred: !decided,
		}
		switch {
		case !found:
			best, found = s, true
		case s.Outcome == Disallowed:
		case best.Outcome == Disallowed || s.sooner(&best):
			best = s
		}
		if decided {
			break
		}
	}
	return best, found
}

// fitsSize reports whether a rule on curves names one of the asset's key
// size; true when the size is unknown or the curve is known.
func (r *rule) fitsSize(a *Asset) bool {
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

// curvesStated lists the curves the asset's own fields state, each once; none
// when a curve field holds a spelling the registry does not know.
func curvesStated(metadata map[string]string) []string {
	d := mustLoad()
	var out []string
	for _, key := range curveFields {
		if v := metadata[key]; v != "" {
			i, ok := d.curves.index[normalize(v)]
			if !ok {
				return nil
			}
			out = append(out, d.curves.rows[i].Name)
		}
	}
	return distinct(append(out, curvesSpelled(valuesOf(metadata, ownNames)...)...))
}

func valuesOf(metadata map[string]string, keys []string) []string {
	out := make([]string, len(keys))
	for i, key := range keys {
		out[i] = metadata[key]
	}
	return out
}

// curvesSpelled lists the curves names spell, whole, in a compound or a list,
// or as an IKE group number ("DH31" is X25519). The curve
// of a hybrid is left out: it is no fact about the classical algorithm beside it.
func curvesSpelled(names ...string) []string {
	d := mustLoad()
	var out []string
	for _, name := range names {
		for _, entry := range listSeparators.Split(name, -1) {
			plain, _, rest := d.curveRuns(splitName(entry))
			for _, c := range plain {
				out = append(out, c.Name)
			}
			for _, part := range rest {
				if curve := ikeCurves[normalize(part)]; curve != "" {
					out = append(out, curve)
				}
			}
		}
	}
	return distinct(out)
}
