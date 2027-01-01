// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"slices"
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

// NISTDeadline gives NIST's current schedule for new use (signing, starting a
// key establishment) of a quantum-vulnerable asset, by its curve, group or
// key size. Verifying and recomputing keys for data already protected stay
// allowed as legacy use.
//
// An asset that does not state the fact that decides, or states one that
// disagrees with another or that its algorithm cannot have, gets the earliest
// schedule the algorithm can have, with Inferred set; that is never "already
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
	p := nistProfile()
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

// certificateNames name the algorithm of a certificate's signature.
var certificateNames = []string{"certificateAlgorithm", "signatureAlgorithm"}
