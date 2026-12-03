// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// Outcome is what one profile says about an asset.
type Outcome string

// Outcomes. Assess gives Unverified when a rule needs a fact the asset does
// not carry, so a missing fact never becomes an approval. A rule may also
// give it, naming the facts a scan cannot see that the source decides by.
// Minor versions may add outcomes.
const (
	Approved   Outcome = "approved"
	Deprecated Outcome = "deprecated"
	Disallowed Outcome = "disallowed"
	Unverified Outcome = "unverified"
)

var ruleOutcomes = map[Outcome]bool{Approved: true, Deprecated: true, Disallowed: true, Unverified: true}

// Fact is one property of an asset that a rule can need.
type Fact string

// Facts a rule can need.
const (
	FactCurve     Fact = "curve"
	FactDHGroup   Fact = "dh_group"
	FactParameter Fact = "parameter"
	FactKeyBits   Fact = "key_bits"
	// FactOperation is whether a key is used for key agreement or signatures.
	FactOperation Fact = "operation"
	// FactUseCase is the deployment context a source decides by, such as a
	// protocol standard or an interoperability requirement.
	FactUseCase Fact = "use_case"
)

var facts = map[Fact]bool{FactCurve: true, FactDHGroup: true, FactParameter: true, FactKeyBits: true, FactOperation: true, FactUseCase: true}

// CitationKind says whether a profile cites the issuing document itself.
type CitationKind string

// Citation kinds.
const (
	Primary   CitationKind = "primary"
	Secondary CitationKind = "secondary"
)

// Profile is one published list of approved and weak cryptography, such as
// NSA PP-26-4956 or NIST SP 800-131A.
type Profile struct {
	ID           string       `yaml:"id"`
	Issuer       string       `yaml:"issuer"`
	Title        string       `yaml:"title"`
	Citation     string       `yaml:"citation"`
	CitationKind CitationKind `yaml:"citation_kind"`
	Effective    time.Time    `yaml:"effective"`
}

// Verdict is one profile's judgment of one asset.
type Verdict struct {
	Profile string
	Outcome Outcome
	// DeprecatedAfter and DisallowedAfter are set on Deprecated only: the
	// source deprecates or disallows the asset after that day. A zero time is
	// a milestone the source does not set.
	DeprecatedAfter time.Time
	DisallowedAfter time.Time
	// Clause cites the part of the source the deciding rule encodes.
	Clause string
	// Missing is set on Unverified only: the facts the deciding rule needs.
	Missing []Fact
}

// Asset is what Assess judges: one finding's algorithm and the facts about it.
// The zero value of every field is an unknown fact.
type Asset struct {
	Family Family
	// Name is the algorithm name as the producer spelled it.
	Name    string
	Curve   Curve
	DHGroup DHGroup
	// Parameter is the number that selects a parameter set, such as 768 in
	// ML-KEM-768 or 2048 in RSA-2048.
	Parameter int
	// KeyBits is the key or modulus size from keyLength or materialSize; a
	// known DHGroup also gives it. A number in the name never does: the 256
	// in RSA-OAEP-256 is the hash.
	KeyBits int
	// Classical is the classical half of a hybrid, when the producer names it.
	Classical Family
}

func (a *Asset) keyBits() int {
	if a.KeyBits > 0 {
		return a.KeyBits
	}
	return a.DHGroup.Bits
}

// modulusFamilies are the finite-field families, which name no curve.
var modulusFamilies = map[string]bool{"RSA": true, "DSA": true, "DH": true, "ElGamal": true}

// AssetFromMetadata builds an Asset from producer metadata, with the family
// Classify gives, or DH for a named finite-field group. A curve is read only from ellipticCurve, materialCurve (a
// key's curve) and the algorithm names, never from algorithmParameterSetIdentifier, which is the hash size
// on "ECDSA-SHA384" and 255 on X25519; that field gives the parameter of a
// post-quantum family only.
func AssetFromMetadata(metadata map[string]string) (Asset, bool) {
	f, ok := Classify(metadata)
	if !ok {
		// A named finite-field group ("ffdhe3072") is a DH key exchange even
		// where no family spelling says so.
		if g := firstResolved(metadata, familySources, ResolveDHGroup); g.Name != "" {
			f, _, ok = Resolve("DH")
		}
	}
	if !ok {
		return Asset{}, false
	}
	a := Asset{Family: f, Name: metadata["algorithmName"]}
	a.Curve = curveOf(metadata, f)
	a.DHGroup = firstResolved(metadata, familySources, ResolveDHGroup)
	a.Parameter = parameterOf(metadata, f)
	a.KeyBits = positive(metadata["keyLength"])
	if a.KeyBits == 0 {
		a.KeyBits = positive(metadata["materialSize"])
	}
	if classical, _, found := Resolve(metadata["classicalAlgorithm"]); found && f.PQCStatus == Hybrid {
		a.Classical = classical
	}
	return a, true
}

// curveOf reads a typed curve field first. A hybrid then takes the curve its
// row names; any other family reads its algorithm names, never borrowing a
// curve from a hybrid spelling beside it.
func curveOf(metadata map[string]string, f Family) Curve {
	if c := firstResolved(metadata, []string{"ellipticCurve", "materialCurve", "curve"}, ResolveCurve); c.Name != "" {
		return c
	}
	if f.PQCStatus == Hybrid {
		c, _ := ResolveCurve(f.Curve)
		return c
	}
	var found Curve
	for _, key := range familySources {
		c, ok := ResolveCurve(metadata[key])
		switch {
		case metadata[key] == "" || !ok:
		case found.Name == "":
			found = c
		case found.Name != c.Name:
			return Curve{} // two names, two curves: unknown
		}
	}
	return found
}

func firstResolved[T any](metadata map[string]string, keys []string, resolve func(string) (T, bool)) T {
	for _, key := range keys {
		if v := metadata[key]; v != "" {
			if found, ok := resolve(v); ok {
				return found
			}
		}
	}
	var zero T
	return zero
}

// parameterOf reads the trailing number of a name that resolves to the
// family, then the parameter set of a post-quantum family.
func parameterOf(metadata map[string]string, f Family) int {
	for _, key := range familySources {
		if p := parameterIn(metadata[key], f); p > 0 {
			return p
		}
	}
	if f.PQCStatus == Safe {
		return positive(metadata["algorithmParameterSetIdentifier"])
	}
	return 0
}

// parameterIn reads the parameter of the family from a name, whole or from
// a run of its parts, so "HashML-DSA-87-SHA512" keeps its 87.
func parameterIn(name string, f Family) int {
	if named, p, found := Resolve(name); found {
		if named.Name == f.Name {
			return p
		}
		return 0
	}
	parts := splitName(name)
	for i := range parts {
		for j := len(parts); j > i; j-- {
			if named, p, found := Resolve(strings.Join(parts[i:j], "-")); found && p > 0 && named.Name == f.Name {
				return p
			}
		}
	}
	return 0
}

func positive(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Assess judges an asset against every profile whose rules name its family,
// in profiles.yaml order; a profile that does not cover the family gives no
// verdict.
//
//nolint:gocritic // Asset is a value callers build inline; one copy per call is cheaper than an API that takes a pointer.
func Assess(asset Asset) []Verdict {
	if asset.Family.Name == "" {
		return nil
	}
	var out []Verdict
	ps := mustProfiles()
	for i := range ps {
		if v, ok := ps[i].assess(&asset); ok {
			out = append(out, v)
		}
	}
	return out
}

// Profiles returns every profile in profiles.yaml order.
func Profiles() []Profile {
	ps := mustProfiles()
	out := make([]Profile, len(ps))
	for i := range ps {
		out[i] = ps[i].Profile
	}
	return out
}

type profile struct {
	Profile `yaml:",inline"`
	Rules   []rule `yaml:"rules"`
}

// rule matches an asset when its family is named (by name or status) and
// every condition it sets holds. The first matching rule decides; a rule
// that cannot be decided for want of a fact makes the verdict Unverified.
type rule struct {
	Families        []string  `yaml:"families"`
	Statuses        []Status  `yaml:"statuses"`
	Curves          []string  `yaml:"curves"`
	DHGroups        []string  `yaml:"dh_groups"`
	Parameters      []int     `yaml:"parameters"`
	MinKeyBits      int       `yaml:"min_key_bits"`
	Outcome         Outcome   `yaml:"outcome"`
	DeprecatedAfter time.Time `yaml:"deprecated_after"`
	DisallowedAfter time.Time `yaml:"disallowed_after"`
	Clause          string    `yaml:"clause"`
	// Missing is set on an unverified rule: the facts the source decides by.
	Missing []Fact `yaml:"missing"`
}

func (p *profile) assess(a *Asset) (Verdict, bool) {
	for i := range p.Rules {
		r := &p.Rules[i]
		if !r.namesFamily(a.Family) {
			continue
		}
		missing, holds := r.conditions(a)
		switch {
		case !holds:
			continue
		case len(missing) > 0:
			return Verdict{Profile: p.ID, Outcome: Unverified, Clause: r.Clause, Missing: missing}, true
		default:
			return Verdict{
				Profile: p.ID, Outcome: r.Outcome, Clause: r.Clause, Missing: r.Missing,
				DeprecatedAfter: r.DeprecatedAfter, DisallowedAfter: r.DisallowedAfter,
			}, true
		}
	}
	return Verdict{}, false
}

func (r *rule) namesFamily(f Family) bool {
	return slices.Contains(r.Families, f.Name) || slices.Contains(r.Statuses, f.PQCStatus)
}

// conditions reports whether no condition fails, and which ones cannot be
// checked because the asset lacks the fact.
func (r *rule) conditions(a *Asset) (missing []Fact, holds bool) {
	check := func(set bool, fact Fact, known, ok bool) bool {
		switch {
		case !set:
			return true
		case !known:
			missing = append(missing, fact)
			return true
		}
		return ok
	}
	holds = check(len(r.Curves) > 0, FactCurve, a.Curve.Name != "", slices.Contains(r.Curves, a.Curve.Name)) &&
		check(len(r.DHGroups) > 0, FactDHGroup, a.DHGroup.Name != "", slices.Contains(r.DHGroups, a.DHGroup.Name)) &&
		check(len(r.Parameters) > 0, FactParameter, a.Parameter > 0, slices.Contains(r.Parameters, a.Parameter)) &&
		check(r.MinKeyBits > 0, FactKeyBits, a.keyBits() > 0, a.keyBits() >= r.MinKeyBits)
	return missing, holds
}

func (r *rule) unconditional() bool {
	return len(r.Curves) == 0 && len(r.DHGroups) == 0 && len(r.Parameters) == 0 && r.MinKeyBits == 0
}

//go:embed profiles.yaml
var profilesYAML []byte

var loadProfiles = sync.OnceValues(func() ([]profile, error) { return parseProfiles(profilesYAML, mustLoad()) })

func mustProfiles() []profile {
	ps, err := loadProfiles()
	if err != nil {
		panic(err) // the profiles are embedded; a parse failure is a build defect
	}
	return ps
}

type profilesFile struct {
	Profiles []profile `yaml:"profiles"`
}

var profileID = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*$`)

func parseProfiles(b []byte, d *dataset) ([]profile, error) {
	var file profilesFile
	decoder := yaml.NewDecoder(bytes.NewReader(b))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("pqcdataset: parse profiles: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("pqcdataset: parse profiles: more than one YAML document")
	}
	seen := map[string]bool{}
	for i := range file.Profiles {
		p := &file.Profiles[i]
		if seen[p.ID] {
			return nil, fmt.Errorf("pqcdataset: profile %q appears twice", p.ID)
		}
		seen[p.ID] = true
		if err := p.validate(d); err != nil {
			return nil, fmt.Errorf("pqcdataset: profile %q: %w", p.ID, err)
		}
	}
	return file.Profiles, nil
}

func (p *profile) validate(d *dataset) error {
	u, err := url.Parse(p.Citation)
	switch {
	case !profileID.MatchString(p.ID):
		return fmt.Errorf("id %q is not lower-case words joined by dashes or dots", p.ID)
	case p.Issuer == "" || p.Title == "":
		return fmt.Errorf("issuer and title are required")
	case err != nil || u.Scheme != "https" || u.Host == "":
		return fmt.Errorf("citation %q is not an https URL", p.Citation)
	case p.CitationKind != Primary && p.CitationKind != Secondary:
		return fmt.Errorf("invalid citation_kind %q", p.CitationKind)
	case p.Effective.IsZero():
		return fmt.Errorf("effective date is required")
	case len(p.Rules) == 0:
		return fmt.Errorf("no rules")
	}
	for i := range p.Rules {
		if err := p.Rules[i].validate(d); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		for j := range i {
			if p.Rules[j].shadows(&p.Rules[i], d) {
				return fmt.Errorf("rule %d never applies: rule %d already decides every family it names", i+1, j+1)
			}
		}
	}
	return nil
}

func (r *rule) validate(d *dataset) error {
	if err := r.validateNames(d); err != nil {
		return err
	}
	dated := !r.DeprecatedAfter.IsZero() || !r.DisallowedAfter.IsZero()
	switch {
	case !ruleOutcomes[r.Outcome]:
		return fmt.Errorf("invalid outcome %q", r.Outcome)
	case r.Outcome == Deprecated && !dated:
		return fmt.Errorf("deprecated needs deprecated_after or disallowed_after")
	case r.Outcome != Deprecated && dated:
		return fmt.Errorf("only a deprecated rule carries dates")
	case (r.Outcome == Unverified) != (len(r.Missing) > 0):
		return fmt.Errorf("an unverified rule, and only one, names the missing facts")
	case slices.ContainsFunc(r.Missing, func(f Fact) bool { return !facts[f] }):
		return fmt.Errorf("unknown fact in missing %v", r.Missing)
	case !r.DeprecatedAfter.IsZero() && !r.DisallowedAfter.IsZero() && !r.DeprecatedAfter.Before(r.DisallowedAfter):
		return fmt.Errorf("deprecated_after is not before disallowed_after")
	case r.MinKeyBits < 0:
		return fmt.Errorf("negative min_key_bits")
	case r.Clause == "":
		return fmt.Errorf("clause is required")
	}
	return nil
}

// validateNames checks that every family, status, curve and group a rule
// names exists, so a typo is a load error and not a rule that never fires.
func (r *rule) validateNames(d *dataset) error {
	if len(r.Families) == 0 && len(r.Statuses) == 0 {
		return fmt.Errorf("names no family and no status")
	}
	for _, name := range r.Families {
		if f, ok := d.index[normalize(name)]; !ok || f.Name != name {
			return fmt.Errorf("unknown family %q (use the family name, not an alias)", name)
		}
	}
	for _, s := range r.Statuses {
		if !storedStatuses[s] {
			return fmt.Errorf("invalid status %q", s)
		}
	}
	return r.validateConditions(d)
}

func (r *rule) validateConditions(d *dataset) error {
	for _, name := range r.Curves {
		if c, ok := d.curves.lookup(name); !ok || c.Name != name {
			return fmt.Errorf("unknown curve %q (use the registry name)", name)
		}
	}
	for _, name := range r.DHGroups {
		if g, ok := d.dhGroups.lookup(name); !ok || g.Name != name {
			return fmt.Errorf("unknown dh group %q (use the registry name)", name)
		}
	}
	for _, n := range r.Parameters {
		if n <= 0 {
			return fmt.Errorf("parameter %d is not positive", n)
		}
	}
	return nil
}

// shadows reports whether r, being unconditional, decides every asset the
// later rule other could match.
func (r *rule) shadows(other *rule, d *dataset) bool {
	if !r.unconditional() {
		return false
	}
	for _, name := range other.Families {
		if !r.namesFamily(*d.index[normalize(name)]) {
			return false
		}
	}
	for _, s := range other.Statuses {
		if !slices.Contains(r.Statuses, s) {
			return false
		}
	}
	return true
}
