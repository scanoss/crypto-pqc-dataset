// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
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
	// FactIdentity is one algorithm with one consistent set of facts: Assess
	// names it when the asset's own fields hold an unknown word, a second
	// algorithm, or a curve, size or parameter set that disagrees.
	FactIdentity Fact = "identity"
)

var facts = map[Fact]bool{FactCurve: true, FactDHGroup: true, FactParameter: true, FactKeyBits: true, FactOperation: true, FactUseCase: true, FactIdentity: true}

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
	// SupersededBy is the ID of the profile whose dates and statuses replace
	// this one's, by its issuer's own statement; empty on a current profile.
	SupersededBy string `yaml:"superseded_by"`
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
	Name string
	// Curve is the one curve the asset's own fields state; unknown when they
	// state none or disagree.
	Curve Curve
	// DHGroup is set on DH only.
	DHGroup DHGroup
	// Parameter is the number that selects a parameter set, such as 768 in
	// ML-KEM-768 or 2048 in RSA-2048.
	Parameter int
	// KeyBits is the key or modulus size from keyLength, materialSize and, on
	// DH, a named group. A number in the name never gives it: the 256 in
	// RSA-OAEP-256 is the hash.
	KeyBits int
	// Classical is the classical half of a hybrid, when the producer names it.
	Classical Family
	// Parts are the algorithms the asset's own names hold besides Family: the
	// entries of a list such as "ecdh-sha2-nistp384,mlkem768x25519-sha256",
	// a hybrid beside another algorithm as in "ECDSA-P521-X25519MLKEM768", or
	// a name of another family. Assess judges each.
	Parts []Asset

	// doubt is why the metadata the asset was built from does not state one
	// consistent set of facts that are the asset's (see approvalDoubt); an
	// asset with a doubt is never approved.
	doubt string
	// dates is what NISTDeadline reads instead of the public facts, which are
	// unknown when the fields disagree; nil on an asset a caller builds.
	dates *datesRead
	// scheme is set on an RSA asset whose metadata states PKCS #1 v1.5 or X9.31.
	scheme rsaScheme
}

// modulusFamilies are the finite-field families, which name no curve.
var modulusFamilies = map[string]bool{"RSA": true, "DSA": true, "DH": true, "ElGamal": true}

// ownNames name the asset's own algorithm and curveFields its curve. The
// other fields Classify reads, certificateAlgorithm and signatureAlgorithm,
// name other assets, so no fact about this one is read from them.
var (
	ownNames    = []string{"algorithmFamily", "materialAlgorithm", "algorithmName"}
	curveFields = []string{"ellipticCurve", "materialCurve", "curve"}
)

// AssetFromMetadata builds an Asset from producer metadata, with the family
// Classify gives, or DH for a named finite-field group. Every curve, size
// and parameter set is gathered from the asset's own fields, and a fact is
// known only when they all agree on it. A curve is never read from
// algorithmParameterSetIdentifier, which is the hash size on "ECDSA-SHA384"
// and 255 on X25519; that field gives the parameter of a post-quantum family
// only. NISTDeadline does read a curve or a group that is spelled there.
func AssetFromMetadata(metadata map[string]string) (Asset, bool) {
	if isTLSFinding(metadata) {
		return tlsAsset(metadata, readTLS(metadata))
	}
	return fieldsAsset(metadata)
}

// fieldsAsset is AssetFromMetadata for a finding that is no TLS finding.
func fieldsAsset(metadata map[string]string) (Asset, bool) {
	a, ok := assetOf(metadata)
	if !ok {
		return Asset{}, false
	}
	curves := fieldCurves(metadata)
	a.Parts = partsOf(metadata, a.Family, curves)
	a.setDates(readDates(metadata, a.Family, nil, curves))
	a.doubt = approvalDoubt(metadata, a)
	return a, true
}

// partsOf lists the algorithms the asset's own names hold beside its family:
// each entry of a list, each hybrid in a compound, and a name of another
// family. Two names are not two algorithms when one only refines the
// other: a post-quantum name beside its hybrid ("ML-KEM" on X25519MLKEM768)
// is the hybrid's half, and a bare curve or EC key ("secp384r1") beside an
// elliptic-curve algorithm states its curve. Each part keeps the asset's
// curve, size and parameter fields.
func partsOf(metadata map[string]string, f Family, curves []string) []Asset {
	shared := maps.Clone(metadata)
	for _, key := range familySources {
		delete(shared, key)
	}
	delete(shared, "keyLengthCapture") // read only on a finding of one algorithm
	var parts []Asset
	for _, key := range ownNames {
		algorithms := algorithmsIn(metadata[key])
		if len(algorithms) == 1 {
			g, ok := familyOf(map[string]string{key: algorithms[0]})
			if !ok || g.Name == f.Name || g.PQCStatus == NotApplicable ||
				(g.PQCStatus == Safe && f.PQCStatus == Hybrid) || (g.Name == "EC" && mayHaveCurve(f)) {
				continue
			}
		}
		for _, algorithm := range algorithms {
			m := maps.Clone(shared)
			m[key] = algorithm
			if part, ok := assetOf(m); ok {
				part.setDates(readDates(m, part.Family, nil, curves))
				parts = append(parts, part)
			}
		}
	}
	return parts
}

// setDates keeps what readDates read, with the public facts it was read
// beside, and the RSA scheme when every RSA algorithm of it has that one.
func (a *Asset) setDates(algorithms []statement) {
	a.dates = &datesRead{algorithms: algorithms, facts: factsNow(a)}
	if a.Family.Name != familyRSA {
		return
	}
	var schemes []rsaScheme
	for i := range algorithms {
		if algorithms[i].family == familyRSA {
			schemes = append(schemes, algorithms[i].rsa.schemes()...)
		}
	}
	if schemes = distinct(schemes); len(schemes) == 1 {
		a.scheme = schemes[0]
	} else if len(schemes) > 1 {
		a.scheme = schemePKCS1
	}
}

func assetOf(metadata map[string]string) (Asset, bool) {
	f, ok := familyOf(metadata)
	if !ok {
		return Asset{}, false
	}
	return assetFor(metadata, f), true
}

// assetFor builds the asset of family f with the facts its own fields state.
func assetFor(metadata map[string]string, f Family) Asset {
	a := Asset{Family: f, Name: metadata["algorithmName"]}
	if classical, _, found := Resolve(metadata["classicalAlgorithm"]); found && f.PQCStatus == Hybrid {
		a.Classical = classical
	}
	own := map[string]string{"classicalAlgorithm": metadata["classicalAlgorithm"]}
	for _, key := range ownNames {
		own[key] = metadata[key]
	}
	if o, found := familyOf(own); !found || o.Name != f.Name {
		// The family is another asset's, so no fact here is about it but the
		// curve its own name spells, which only the dates read.
		return a
	}
	a.Curve = curveOf(metadata, f)
	a.DHGroup, a.KeyBits = sizeOf(metadata, f)
	a.Parameter = parameterOf(metadata, f)
	if modulusFamilies[f.Name] && a.Parameter > 0 && a.Parameter != a.KeyBits {
		// The number in "RSA-2048" may be the key size, so a size field that
		// says otherwise is a disagreement; alone it is no size ("RSA-OAEP-256").
		a.DHGroup, a.KeyBits = DHGroup{}, 0
	}
	return a
}

// familyOf is Classify read as no TLS finding, or DH when a field names a
// finite-field group ("ffdhe3072") and no family spelling says what it is.
func familyOf(metadata map[string]string) (Family, bool) {
	if f, ok := classifyFields(metadata); ok {
		return f, true
	}
	for _, key := range familySources {
		if _, named := ResolveDHGroup(metadata[key]); named {
			f, _, ok := Resolve("DH")
			return f, ok
		}
	}
	return Family{}, false
}

// listSeparators split a list of algorithms, such as an SSH or TLS
// preference list.
var listSeparators = regexp.MustCompile(`[,;:]`)

// algorithmsIn splits a name into the algorithms it holds: each entry of a
// list, and in an entry each hybrid apart from the rest of the entry.
func algorithmsIn(name string) []string {
	d := mustLoad()
	entries := listSeparators.Split(name, -1)
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		_, hybrids, rest := d.curveRuns(splitName(entry))
		var split []string
		for _, h := range hybrids {
			split = append(split, h.Name)
		}
		if len(rest) > 0 {
			split = append(split, strings.Join(rest, "-"))
		}
		if len(split) < 2 {
			split = []string{entry}
		}
		out = append(out, split...)
	}
	return out
}

// curveOf gives the one curve the asset's own fields state. A curve field
// must be one curve's spelling; an algorithm name states the curves it
// spells. Any disagreement, or a field no curve can be read from, leaves the
// curve unknown.
func curveOf(metadata map[string]string, f Family) Curve {
	d := mustLoad()
	var stated []string
	for _, key := range curveFields {
		if v := metadata[key]; v != "" {
			i, ok := d.curves.index[normalize(v)]
			if !ok {
				return Curve{}
			}
			stated = append(stated, d.curves.rows[i].Name)
		}
	}
	for _, key := range ownNames {
		if v := metadata[key]; v != "" {
			curves, ok := d.curvesNamed(v, f)
			if !ok {
				return Curve{}
			}
			stated = append(stated, curves...)
		}
	}
	name, ok := agreed(stated)
	if !ok {
		return Curve{}
	}
	c, _ := ResolveCurve(name)
	return c
}

// sizeOf gives the key size the asset's own fields agree on, from keyLength,
// materialSize and, on DH only, the groups its names spell: "RSA-ffdhe4096"
// says nothing about the RSA key. Two groups, or a size that contradicts the
// group, leave both unknown.
func sizeOf(metadata map[string]string, f Family) (DHGroup, int) {
	var sizes []int
	for _, key := range []string{"keyLength", "materialSize"} {
		if n := positive(metadata[key]); n > 0 {
			sizes = append(sizes, n)
		}
	}
	var groups []string
	if f.Name == "DH" {
		d := mustLoad()
		for _, key := range ownNames {
			for _, i := range d.dhGroups.all(metadata[key]) {
				groups = append(groups, d.dhGroups.rows[i].Name)
				sizes = append(sizes, d.dhGroups.rows[i].Bits)
			}
		}
	}
	bits, _ := agreed(sizes)
	group, _ := agreed(groups)
	switch {
	case bits == 0 || (len(groups) > 0 && group == ""):
		return DHGroup{}, 0
	case group == "":
		return DHGroup{}, bits
	}
	g, _ := ResolveDHGroup(group)
	return g, bits
}

// parameterOf gives the parameter the asset's own names agree on, with the
// parameter set of a post-quantum family.
func parameterOf(metadata map[string]string, f Family) int {
	var found []int
	for _, key := range ownNames {
		params, ok := parametersIn(metadata[key], f)
		if !ok {
			return 0
		}
		found = append(found, params...)
	}
	if n := positive(metadata["algorithmParameterSetIdentifier"]); n > 0 && f.PQCStatus == Safe {
		found = append(found, n)
	}
	p, _ := agreed(found)
	return p
}

// parametersIn reads the parameters of the family from a name, whole or from
// runs of its parts, so "HashML-DSA-87-SHA512" keeps its 87. ok is false
// when the name gives another post-quantum family a parameter: "ML-DSA-87"
// beside an ML-KEM family says nothing about the ML-KEM parameter set.
func parametersIn(name string, f Family) (params []int, ok bool) {
	add := func(named Family, p int) bool {
		switch {
		case p == 0:
		case named.Name == f.Name:
			params = append(params, p)
		case named.PQCStatus == Safe:
			return false
		}
		return true
	}
	if named, p, found := Resolve(name); found {
		return params, add(named, p)
	}
	parts := splitName(name)
	longest := mustLoad().maxParts + 1 // a spelling and its number
	for i := 0; i < len(parts); {
		j := min(len(parts), i+longest)
		for ; j > i; j-- {
			if named, p, found := Resolve(strings.Join(parts[i:j], "-")); found {
				if !add(named, p) {
					return nil, false
				}
				break
			}
		}
		i = max(j, i+1)
	}
	return params, true
}

// agreed gives the one value values hold, however often; false when they
// hold none or several.
func agreed[T comparable](values []T) (T, bool) {
	var zero T
	if len(values) == 0 || slices.ContainsFunc(values, func(v T) bool { return v != values[0] }) {
		return zero, false
	}
	return values[0], true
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
// verdict. An asset with parts gets, from each profile, the least favorable
// verdict across the asset and its parts, and no verdict from a profile that
// approves some and does not judge another. An approval of an asset built from
// metadata stands only when that metadata states one algorithm and one
// consistent set of facts, every token accounted for; otherwise it is
// Unverified, missing FactIdentity.
//
//nolint:gocritic // Asset is a value callers build inline; one copy per call is cheaper than an API that takes a pointer.
func Assess(asset Asset) []Verdict {
	if asset.Family.Name == "" {
		return nil
	}
	judged := append([]Asset{asset}, asset.Parts...)
	var out []Verdict
	ps := mustProfiles()
	for i := range ps {
		var worst Verdict
		unjudged := false
		for j := range judged {
			v, ok := ps[i].assess(&judged[j])
			switch {
			case !ok:
				// A hash or a cipher beside a key exchange is out of every profile's scope.
				unjudged = unjudged || judged[j].Family.PQCStatus != NotApplicable
			case worst.Outcome == "" || v.lessFavorable(&worst):
				worst = v
			}
		}
		switch {
		case worst.Outcome == Approved && unjudged:
		case worst.Outcome == Approved && asset.doubt != "":
			out = append(out, Verdict{Profile: worst.Profile, Outcome: Unverified, Clause: worst.Clause, Missing: []Fact{FactIdentity}})
		case worst.Outcome != "":
			out = append(out, worst)
		}
	}
	return out
}

var outcomeRank = map[Outcome]int{Approved: 0, Deprecated: 1, Unverified: 2, Disallowed: 3}

// lessFavorable orders verdicts by outcome, unverified above deprecated
// since the missing fact may disallow, then by the earlier date.
func (v *Verdict) lessFavorable(w *Verdict) bool {
	if outcomeRank[v.Outcome] != outcomeRank[w.Outcome] {
		return outcomeRank[v.Outcome] > outcomeRank[w.Outcome]
	}
	if !v.DisallowedAfter.Equal(w.DisallowedAfter) {
		return earlier(v.DisallowedAfter, w.DisallowedAfter)
	}
	return earlier(v.DeprecatedAfter, w.DeprecatedAfter)
}

// earlier reports whether a is a date before b, where a zero date is never.
func earlier(a, b time.Time) bool {
	return !a.IsZero() && (b.IsZero() || a.Before(b))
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
	Scheme          rsaScheme `yaml:"scheme"`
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
	// A family that can use a curve or a finite-field group uses one of them.
	otherKind := a.Curve.Name != "" && !modulusFamilies[a.Family.Name]
	holds = check(r.Scheme != "", FactOperation, a.scheme != schemePKCS1, a.scheme == r.Scheme) &&
		check(len(r.Curves) > 0, FactCurve, a.Curve.Name != "", slices.Contains(r.Curves, a.Curve.Name)) &&
		check(len(r.DHGroups) > 0, FactDHGroup, a.DHGroup.Name != "" || otherKind, slices.Contains(r.DHGroups, a.DHGroup.Name)) &&
		check(len(r.Parameters) > 0, FactParameter, a.Parameter > 0, slices.Contains(r.Parameters, a.Parameter)) &&
		check(r.MinKeyBits > 0, FactKeyBits, a.KeyBits > 0, a.KeyBits >= r.MinKeyBits)
	return missing, holds
}

func (r *rule) unconditional() bool {
	return len(r.Curves) == 0 && len(r.DHGroups) == 0 && len(r.Parameters) == 0 && r.MinKeyBits == 0 && r.Scheme == ""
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
	for i := range file.Profiles {
		p := &file.Profiles[i]
		if p.SupersededBy != "" && (!seen[p.SupersededBy] || p.SupersededBy == p.ID) {
			return nil, fmt.Errorf("pqcdataset: profile %q: superseded_by %q is no other profile", p.ID, p.SupersededBy)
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
	if r.Scheme != "" && r.Scheme != schemePKCS1Encryption && r.Scheme != schemeX931 {
		return fmt.Errorf("unknown scheme %q", r.Scheme)
	}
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
