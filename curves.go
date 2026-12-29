// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"slices"
	"strings"
)

// CurveClass is what kind of curve a Curve is: its form, or pairing-friendly
// for a curve built for pairings, whatever its form.
type CurveClass string

// Curve classes. Minor versions may add classes.
const (
	Weierstrass     CurveClass = "weierstrass"
	Montgomery      CurveClass = "montgomery"
	Edwards         CurveClass = "edwards"
	PairingFriendly CurveClass = "pairing-friendly"
)

var curveClasses = map[CurveClass]bool{Weierstrass: true, Montgomery: true, Edwards: true, PairingFriendly: true}

// Curve is one named elliptic curve. The zero Curve is an unknown curve.
type Curve struct {
	// Name is the CycloneDX 1.7 ellipticCurve spelling, such as "nist/P-256".
	Name  string     `yaml:"name"`
	Class CurveClass `yaml:"class"`
	// Bits is the key size, such as 384 on P-384 and 256 on Ed25519.
	Bits    int      `yaml:"bits"`
	Aliases []string `yaml:"aliases"`
}

// DHGroup is one named finite-field Diffie-Hellman group. The zero DHGroup is
// an unknown group.
type DHGroup struct {
	// Name is the group's own name, such as "ffdhe2048" or "modp3072".
	Name string `yaml:"name"`
	// Bits is the size of the modulus.
	Bits int `yaml:"bits"`
	// Source cites the document that defines the group.
	Source  string   `yaml:"source"`
	Aliases []string `yaml:"aliases"`
}

// registry resolves a spelling to a row, either whole or embedded in a
// compound name such as "ECDSA-P-256-SHA-256".
type registry[T any] struct {
	rows     []T
	index    map[string]int
	maxParts int
}

func newRegistry[T any](rows []T, spellings func(T) []string) (*registry[T], error) {
	r := &registry[T]{rows: rows, index: make(map[string]int)}
	for i, row := range rows {
		for _, s := range spellings(row) {
			token := normalize(s)
			if token == "" {
				return nil, fmt.Errorf("spelling %q has no letters or digits", s)
			}
			if prev, dup := r.index[token]; dup && prev != i {
				return nil, fmt.Errorf("%q names two rows (%d and %d)", s, prev, i)
			}
			r.index[token] = i
			r.maxParts = max(r.maxParts, len(splitName(s)))
		}
	}
	return r, nil
}

// lookup gives the first row a spelling names, whole or as a run of its
// parts. A spelling never matches inside a part: ES256 is not in AES256.
func (r *registry[T]) lookup(spelling string) (T, bool) {
	if found := r.all(spelling); len(found) > 0 {
		return r.rows[found[0]], true
	}
	var zero T
	return zero, false
}

func (c Curve) spellings() []string   { return append([]string{c.Name}, c.Aliases...) }
func (g DHGroup) spellings() []string { return append([]string{g.Name}, g.Aliases...) }

func validCurve(c Curve) error {
	switch {
	case !strings.Contains(c.Name, "/"):
		return fmt.Errorf("curve %q: name is not a CycloneDX family/name spelling", c.Name)
	case !curveClasses[c.Class]:
		return fmt.Errorf("curve %q: invalid class %q", c.Name, c.Class)
	case c.Bits <= 0:
		return fmt.Errorf("curve %q: bits is required", c.Name)
	}
	return nil
}

func validDHGroup(g DHGroup) error {
	if g.Name == "" || g.Bits <= 0 || g.Source == "" {
		return fmt.Errorf("dh group %q: name, bits and source are required", g.Name)
	}
	return nil
}

// ResolveCurve maps a curve spelling ("secp256r1", "prime256v1", "X25519",
// "nist/P-256") to its registry row, also when the spelling is embedded in a
// compound algorithm name such as "ECDSA-P-256-SHA-256", "ECDH-X25519" or
// "Curve25519-XSalsa20-Poly1305". It reads only names: a caller must never
// pass algorithmParameterSetIdentifier, which on "ECDSA-SHA384" is the hash
// size. A hybrid's spelling is no curve ("X25519MLKEM768"); its row names its
// classical curve. A compound name whose algorithm has no curve, such as
// "RSA-P-384", gives none, and so does a name that spells two curves
// ("ECDSA-P-256-P-384"): which one is meant is unknown.
func ResolveCurve(spelling string) (Curve, bool) {
	d := mustLoad()
	if i, ok := d.curves.index[normalize(spelling)]; ok {
		return d.curves.rows[i].clone(), true
	}
	if f, ok := classifyFields(map[string]string{"algorithmName": spelling}); ok && !mayHaveCurve(f) {
		return Curve{}, false
	}
	found, _, _ := d.curveRuns(splitName(spelling))
	if len(found) != 1 {
		return Curve{}, false
	}
	return found[0].clone(), true
}

// curvesNamed lists every curve a name states about an asset of family f:
// the curves it spells and, when the asset is the hybrid the name spells,
// that hybrid's classical curve. ok is false when a curve cannot be read
// from it: another hybrid, whose curve is no fact about f, or a curve beside
// an algorithm that has none ("RSA-P-384").
func (d *dataset) curvesNamed(name string, f Family) (curves []string, ok bool) {
	if i, found := d.curves.index[normalize(name)]; found {
		return []string{d.curves.rows[i].Name}, true
	}
	plain, hybrids, _ := d.curveRuns(splitName(name))
	if len(plain) > 0 {
		if named, classified := classifyFields(map[string]string{"algorithmName": name}); classified && !mayHaveCurve(named) {
			return nil, false
		}
	}
	for _, c := range plain {
		curves = append(curves, c.Name)
	}
	for _, h := range hybrids {
		if h.Name != f.Name || h.Curve == "" {
			return nil, false
		}
		curves = append(curves, h.Curve)
	}
	return curves, true
}

// curveRuns walks a name's parts left to right and takes, at each place, the
// longest run that spells a hybrid or a curve. A curve-looking part inside a
// hybrid's spelling, as p384 in "ssh-mldsa87-p384", belongs to the hybrid.
// It returns each curve and hybrid once, and the parts outside hybrids.
func (d *dataset) curveRuns(parts []string) (curves []Curve, hybrids []Family, rest []string) {
	longest := max(d.maxParts, d.curves.maxParts)
	for i := 0; i < len(parts); {
		j := min(len(parts), i+longest)
		for ; j > i; j-- {
			token := normalize(strings.Join(parts[i:j], "-"))
			if f, ok := d.index[token]; ok && f.PQCStatus == Hybrid {
				if !slices.ContainsFunc(hybrids, func(h Family) bool { return h.Name == f.Name }) {
					hybrids = append(hybrids, *f)
				}
				break
			}
			if k, ok := d.curves.index[token]; ok {
				if c := d.curves.rows[k]; !slices.ContainsFunc(curves, func(o Curve) bool { return o.Name == c.Name }) {
					curves = append(curves, c)
				}
				rest = append(rest, parts[i:j]...)
				break
			}
		}
		if j == i {
			rest = append(rest, parts[i])
			j++
		}
		i = j
	}
	return curves, hybrids, rest
}

// mayHaveCurve reports whether a family can name an elliptic curve: a
// symmetric algorithm, a pure post-quantum one or a finite-field one cannot.
func mayHaveCurve(f Family) bool {
	return f.PQCStatus != NotApplicable && f.PQCStatus != Safe && !modulusFamilies[f.Name]
}

// all lists the distinct rows a name spells, whole or as runs of its parts,
// longest first.
func (r *registry[T]) all(spelling string) []int {
	if i, ok := r.index[normalize(spelling)]; ok {
		return []int{i}
	}
	var out []int
	parts := splitName(spelling)
	for i := 0; i < len(parts); {
		j := min(len(parts), i+r.maxParts)
		for ; j > i; j-- {
			if k, ok := r.index[normalize(strings.Join(parts[i:j], "-"))]; ok {
				if !slices.Contains(out, k) {
					out = append(out, k)
				}
				break
			}
		}
		i = max(j, i+1)
	}
	return out
}

// ResolveDHGroup maps a finite-field group spelling ("ffdhe2048", "MODP-3072",
// "DH14", "diffie-hellman-group14-sha256") to its registry row.
func ResolveDHGroup(spelling string) (DHGroup, bool) {
	g, ok := mustLoad().dhGroups.lookup(spelling)
	if !ok {
		return DHGroup{}, false
	}
	return g.clone(), true
}

// Curves returns every named curve in dataset order.
func Curves() []Curve {
	rows := mustLoad().curves.rows
	out := make([]Curve, len(rows))
	for i := range rows {
		out[i] = rows[i].clone()
	}
	return out
}

// DHGroups returns every named finite-field group in dataset order.
func DHGroups() []DHGroup {
	rows := mustLoad().dhGroups.rows
	out := make([]DHGroup, len(rows))
	for i := range rows {
		out[i] = rows[i].clone()
	}
	return out
}

func (c Curve) clone() Curve {
	c.Aliases = append([]string(nil), c.Aliases...)
	return c
}

func (g DHGroup) clone() DHGroup {
	g.Aliases = append([]string(nil), g.Aliases...)
	return g
}
