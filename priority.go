// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"math"
)

// PriorityLevel is how soon a quantum-vulnerable finding should migrate to
// post-quantum, P1 first.
type PriorityLevel string

// Priority levels, most urgent first.
const (
	PriorityLevelP1 PriorityLevel = "P1"
	PriorityLevelP2 PriorityLevel = "P2"
	PriorityLevelP3 PriorityLevel = "P3"
)

var levelRank = map[PriorityLevel]int{PriorityLevelP1: 1, PriorityLevelP2: 2, PriorityLevelP3: 3}

// Reachability says whether the project's code reaches a finding.
type Reachability string

// Reachability values. MigrationPriority reads any other value as ReachabilityUnknown.
const (
	ReachabilityReachable   Reachability = "reachable"
	ReachabilityUnreachable Reachability = "unreachable"
	ReachabilityUnknown     Reachability = "unknown"
	// ReachabilityConfigured is a finding declared in a file (a
	// configuration, certificate or key): no code path decides its use.
	ReachabilityConfigured Reachability = "configured"
)

// Valid reports whether r is one of the values above, so a consumer can log a
// value it maps wrongly instead of silently getting P3.
func (r Reachability) Valid() bool {
	switch r {
	case ReachabilityReachable, ReachabilityUnreachable, ReachabilityUnknown, ReachabilityConfigured:
		return true
	}
	return false
}

// PriorityRule is the stable code of the rule that set a priority, for
// consumers that translate or match the reason.
type PriorityRule string

// Priority rules.
const (
	PriorityRuleReachableKeyExchange PriorityRule = "reachable_key_exchange"
	PriorityRuleReachableUseUnknown  PriorityRule = "reachable_use_unknown"
	PriorityRuleReachableSignature   PriorityRule = "reachable_signature"
	PriorityRuleUnreachable          PriorityRule = "unreachable"
	PriorityRuleReachabilityUnknown  PriorityRule = "reachability_unknown"
	// Rules for findings declared in a file.
	PriorityRuleConfiguredKeyExchange       PriorityRule = "configured_key_exchange"
	PriorityRuleConfiguredClassicalFallback PriorityRule = "configured_classical_fallback"
	PriorityRuleConfiguredSignature         PriorityRule = "configured_signature"
)

var priorityRules = map[PriorityRule]struct {
	level  PriorityLevel
	reason string
}{
	PriorityRuleReachableKeyExchange: {PriorityLevelP1, "reachable key exchange or encryption: recorded data can be decrypted later"},
	PriorityRuleReachableUseUnknown:  {PriorityLevelP1, "reachable, use unknown: ranked as key exchange"},
	PriorityRuleReachableSignature:   {PriorityLevelP2, "reachable signature"},
	PriorityRuleUnreachable:          {PriorityLevelP3, "not reached by the project's code"},
	PriorityRuleReachabilityUnknown:  {PriorityLevelP3, "reachability unknown"},
	PriorityRuleConfiguredKeyExchange: {
		PriorityLevelP1,
		"classical key exchange declared in a file: recorded traffic can be decrypted later",
	},
	PriorityRuleConfiguredClassicalFallback: {
		PriorityLevelP2,
		"classical fallback beside a hybrid group: used only with peers without post-quantum support",
	},
	PriorityRuleConfiguredSignature: {
		PriorityLevelP2,
		"signature only: reissue with a post-quantum signature algorithm; recorded traffic is not exposed",
	},
}

// familyRSA is the family whose configured signature reason is replaced.
const familyRSA = "RSA"

// rsaSignatureReason replaces the signature reason for RSA, which also does
// key exchange in TLS_RSA_* suites.
const rsaSignatureReason = "reissue with a post-quantum algorithm; recorded traffic is exposed only where RSA key-exchange suites (TLS_RSA_*) are enabled"

// Priority is the post-quantum migration priority of one quantum-vulnerable finding.
type Priority struct {
	Level  PriorityLevel `json:"level"`
	Rule   PriorityRule  `json:"rule"`
	Reason string        `json:"reason"`
	// DeadlineYear is the earliest year a source sets for the finding, 0 when
	// none does: from DeadlinesOf with Finding.Asset, from its family without.
	DeadlineYear int `json:"deadline_year,omitempty"`
	// DeadlineInferred is set when the curve or key size that decides
	// DeadlineYear or AlreadyDisallowed is unknown: it is the earliest that could apply.
	DeadlineInferred bool `json:"deadline_inferred,omitempty"`
	// AlreadyDisallowed is set when NIST disallows the finding's algorithm
	// today, without giving a year. DeadlineYear is then another source's.
	AlreadyDisallowed bool `json:"already_disallowed,omitempty"`
	// Path is the finding's migration path, carried for Compare.
	Path Path `json:"path"`
}

// MigrationPriority returns the priority of a finding whose migration path is
// m, or false when the finding is not quantum-vulnerable. The path only orders
// findings; the level comes from reachability and use.
func MigrationPriority(f Finding, m Migration, r Reachability) (Priority, bool) {
	if f.Status != Vulnerable {
		return Priority{}, false
	}
	rule := priorityRuleOf(f, r)
	p := Priority{Level: priorityRules[rule].level, Rule: rule, Reason: priorityRules[rule].reason, Path: m.Path}
	family, _, ok := Resolve(f.Family)
	switch {
	case f.Asset != nil && f.Asset.Family.Name != "":
		p.setDeadline(DeadlinesOf(*f.Asset))
	case ok:
		p.DeadlineYear, _ = family.EarliestDeadline()
	}
	if rule == PriorityRuleConfiguredSignature && ok && family.Name == familyRSA {
		p.Reason = rsaSignatureReason
	}
	return p, true
}

// setDeadline takes the soonest of an asset's deadlines, and the year of the
// next one when the soonest is a disallowance already in force.
func (p *Priority) setDeadline(deadlines []AssetDeadline) {
	for i := range deadlines {
		d := &deadlines[i]
		if i == 0 {
			p.DeadlineInferred, p.AlreadyDisallowed = d.Inferred, d.Status == Disallowed
		}
		if year, ok := d.EarliestYear(); ok {
			p.DeadlineYear = year
			return
		}
	}
}

func priorityRuleOf(f Finding, r Reachability) PriorityRule {
	switch r {
	case ReachabilityConfigured:
		return configuredRuleOf(f)
	case ReachabilityReachable:
	case ReachabilityUnreachable:
		return PriorityRuleUnreachable
	case ReachabilityUnknown:
		return PriorityRuleReachabilityUnknown
	default:
		return PriorityRuleReachabilityUnknown
	}
	switch useOf(f) {
	case useSignature:
		return PriorityRuleReachableSignature
	case useKeyExchange:
		return PriorityRuleReachableKeyExchange
	case useUnknown:
	}
	return PriorityRuleReachableUseUnknown
}

// configuredRuleOf ranks a finding declared in a file by its use; a key or
// certificate of unknown use ranks as a signature, since certificates authenticate.
func configuredRuleOf(f Finding) PriorityRule {
	switch useOf(f) {
	case useKeyExchange:
		if f.HybridOffered && isGroupFamily(f.Family) {
			return PriorityRuleConfiguredClassicalFallback
		}
		return PriorityRuleConfiguredKeyExchange
	case useSignature:
		return PriorityRuleConfiguredSignature
	case useUnknown:
	}
	if f.AssetType == "related-crypto-material" || f.AssetType == "certificate" {
		return PriorityRuleConfiguredSignature
	}
	if f.HybridOffered && isGroupFamily(f.Family) {
		return PriorityRuleConfiguredClassicalFallback
	}
	return PriorityRuleConfiguredKeyExchange
}

// groupFamilies are the families a TLS supported group resolves to: only a group
// can be the classical fallback beside a hybrid one.
var groupFamilies = map[string]bool{"EC": true, "ECDH": true, "DH": true, "Brainpool": true, "SM2": true}

func isGroupFamily(name string) bool {
	f, ok := ResolveTLSGroup(name)
	return ok && groupFamilies[f.Name]
}

type use int

const (
	useUnknown use = iota
	useSignature
	useKeyExchange
)

// useOf reads the primitive, then the operation for pke or any other primitive
// (RSA rules report signing as pke), then the family kind.
func useOf(f Finding) use {
	switch f.Primitive {
	case primitiveSignature:
		return useSignature
	case primitiveKeyAgree, primitiveKEM:
		return useKeyExchange
	}
	switch f.Operation {
	case "sign", "verify":
		return useSignature
	case "encrypt", "decrypt", "encapsulate", "decapsulate":
		return useKeyExchange
	}
	if family, _, ok := Resolve(f.Family); ok {
		switch family.Kind {
		case KindSignature:
			return useSignature
		case KindKeyAgreement:
			return useKeyExchange
		case KindDual:
		}
	}
	return useUnknown
}

// Compare orders two priorities for a migration plan: level first, then the
// closest deadline (already disallowed first, none last), then the cheapest path. Unknown values sort
// last. It is an ordering for sorting, not equality: Rule and Reason are ignored.
func (p Priority) Compare(q Priority) int {
	return cmp.Or(
		cmp.Compare(rank(levelRank, p.Level), rank(levelRank, q.Level)),
		cmp.Compare(p.deadlineRank(), q.deadlineRank()),
		cmp.Compare(rank(effort, p.Path), rank(effort, q.Path)),
	)
}

// rank is the value's position in ranks, or after every known value.
func rank[K comparable](ranks map[K]int, k K) int {
	if r, ok := ranks[k]; ok {
		return r
	}
	return len(ranks) + 1
}

func (p Priority) deadlineRank() int {
	switch {
	case p.AlreadyDisallowed:
		return 0
	case p.DeadlineYear == 0:
		return math.MaxInt
	}
	return p.DeadlineYear
}
