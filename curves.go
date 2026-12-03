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
	Name    string     `yaml:"name"`
	Class   CurveClass `yaml:"class"`
	Aliases []string   `yaml:"aliases"`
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

// lookup tries the whole spelling, then each run of whole parts, longest
// first. A spelling never matches inside a part: ES256 is not in AES256.
func (r *registry[T]) lookup(spelling string) (T, bool) {
	if i, ok := r.index[normalize(spelling)]; ok {
		return r.rows[i], true
	}
	parts := splitName(spelling)
	for i := range parts {
		for j := min(len(parts), i+r.maxParts); j > i; j-- {
			if k, ok := r.index[normalize(strings.Join(parts[i:j], "-"))]; ok {
				return r.rows[k], true
			}
		}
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
// compound algorithm name such as "ECDSA-P-256-SHA-256", "ECDH-X25519",
// "Curve25519-XSalsa20-Poly1305" or "X25519MLKEM768". It reads only names:
// a caller must never pass algorithmParameterSetIdentifier, which on
// "ECDSA-SHA384" is the hash size. A compound name whose algorithm has no
// curve, such as "RSA-P-384", gives none, and so does a name that spells two
// curves ("ECDSA-P-256-P-384"): which one is meant is unknown.
func ResolveCurve(spelling string) (Curve, bool) {
	d := mustLoad()
	if i, ok := d.curves.index[normalize(spelling)]; ok {
		return d.curves.rows[i].clone(), true
	}
	if f, ok := Classify(map[string]string{"algorithmName": spelling}); ok && !mayHaveCurve(f) {
		return Curve{}, false
	}
	found := d.curvesIn(spelling)
	if len(found) != 1 {
		return Curve{}, false
	}
	return found[0].clone(), true
}

// curvesIn lists the distinct curves a name spells as whole runs of its
// parts, in order. A run inside a hybrid's spelling is skipped: the P384 in
// "ssh-mldsa87-p384" belongs to the hybrid, which names its curve itself.
func (d *dataset) curvesIn(name string) []Curve {
	parts := splitName(name)
	inHybrid := d.hybridParts(parts)
	var out []Curve
	for i := 0; i < len(parts); {
		j := min(len(parts), i+d.curves.maxParts)
		for ; j > i; j-- {
			if slices.Contains(inHybrid[i:j], true) {
				continue
			}
			if k, ok := d.curves.index[normalize(strings.Join(parts[i:j], "-"))]; ok {
				if c := d.curves.rows[k]; !slices.ContainsFunc(out, func(o Curve) bool { return o.Name == c.Name }) {
					out = append(out, c)
				}
				break
			}
		}
		i = max(j, i+1)
	}
	return out
}

// hybridParts marks the parts that belong to a run spelling a hybrid.
func (d *dataset) hybridParts(parts []string) []bool {
	inHybrid := make([]bool, len(parts))
	for i := range parts {
		for j := min(len(parts), i+d.maxParts); j > i; j-- {
			if f, ok := d.index[normalize(strings.Join(parts[i:j], "-"))]; ok && f.PQCStatus == Hybrid {
				for k := i; k < j; k++ {
					inHybrid[k] = true
				}
				break
			}
		}
	}
	return inHybrid
}

// mayHaveCurve reports whether a family can name an elliptic curve: a
// symmetric algorithm, a pure post-quantum one or a finite-field one cannot.
func mayHaveCurve(f Family) bool {
	return f.PQCStatus != NotApplicable && f.PQCStatus != Safe && !modulusFamilies[f.Name]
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
