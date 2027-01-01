// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
)

const (
	familyDH    = "DH"
	familyEC    = "EC"
	familyECDH  = "ECDH"
	familyECDSA = "ECDSA"
	familyEdDSA = "EdDSA"
	familyMQV   = "MQV"
)

// statement is one classical algorithm the metadata states and the facts that
// can be its own. Several values of one fact leave it unknown.
type statement struct {
	family, field string
	// label is set on the only algorithm of a field that names the asset.
	label bool
	// closed is set on an algorithm no other field states a fact about: a
	// certificate's signature algorithm, or the RSA key transport of a suite.
	closed bool
	// unlisted is set on a scheme or an operation of the family that NIST's page
	// does not name: ISO 9796 signatures, or hashing to a curve.
	unlisted bool
	// ecOnly is set on ECMQV, which has no finite-field group.
	ecOnly bool
	// group is set on an elliptic-curve group spelled as an IKE number, "DH19",
	// which the label familyDH repeats; finite on a label that rules it out, "FFDH".
	group, finite bool
	// curves holds "" for an unknown curve beside the known ones, sizes 0.
	curves, groups []string
	sizes          []int
	// named are the sizes a longer name holds and no field repeats: the 1024 of
	// "RSA-PKCS1-1024". "RSA-1024" alone states its key's size.
	named []int
	rsa   rsaEvidence
	// doubt lists what the facts that do not fit leave unknown.
	doubt []Fact
}

// curveClassesOf are the families NIST dates by curve, with the classes of
// curve each can use.
var curveClassesOf = map[string][]CurveClass{
	familyEC:    {Weierstrass, PairingFriendly, Montgomery, Edwards},
	familyECDSA: {Weierstrass, PairingFriendly},
	familyECDH:  {Weierstrass, PairingFriendly, Montgomery},
	familyMQV:   {Weierstrass, PairingFriendly},
	familyEdDSA: {Edwards},
}

// minModulus is the smallest size read as a modulus beside other readings: a
// smaller number is a curve's, a digest's or a cipher's.
const minModulus = 512

func modulusSize(n int) bool { return n >= minModulus && n%8 == 0 }

func (s *statement) onCurve() bool { return !s.unlisted && curveClassesOf[s.family] != nil }

func (s *statement) onModulus() bool { return modulusFamilies[s.family] }

// canHaveGroup reports whether the algorithm can use a finite-field group.
func (s *statement) canHaveGroup() bool {
	return s.family == familyDH || (s.family == familyMQV && !s.ecOnly)
}

// canUse reports whether the algorithm exists on a curve; "" is any curve. A
// curve NIST does not date is taken at its word, since it settles that there is
// no date, but for a key-agreement curve under a signature: "Curve25519" there
// is a loose name for Ed25519.
func (s *statement) canUse(name string) bool {
	if name == "" {
		return true
	}
	c := curveNamed(name)
	return slices.Contains(curveClassesOf[s.family], c.Class) || (c.Class != Montgomery && !nistScope().curves[name])
}

// canHaveSize reports whether a size can be the algorithm's: a modulus, or the
// size of a curve it can use.
func (s *statement) canHaveSize(n int) bool {
	if (s.onModulus() || s.canHaveGroup()) && modulusSize(n) {
		return true
	}
	rows := mustLoad().curves.rows
	return s.onCurve() && slices.ContainsFunc(rows, func(c Curve) bool {
		return slices.Contains(curveClassesOf[s.family], c.Class) && curveHasSize(&c, n)
	})
}

// hasSize reports a size that a curve or a group of the algorithm has.
func (s *statement) hasSize(n int) bool {
	return slices.Contains(groupBits(s.groups), n) || slices.ContainsFunc(s.curves, func(name string) bool {
		c := curveNamed(name)
		return c.Bits > 0 && curveHasSize(&c, n)
	})
}

// bare reports a statement of the algorithm and no fact about it.
func (s *statement) bare() bool {
	return len(s.curves)+len(s.groups)+len(s.sizes)+len(s.named)+len(s.doubt) == 0 && !s.unlisted && s.rsa == (rsaEvidence{})
}

func (s *statement) merge(t *statement) {
	s.curves = distinct(slices.Concat(s.curves, t.curves))
	s.groups = distinct(slices.Concat(s.groups, t.groups))
	s.sizes = distinct(slices.Concat(s.sizes, t.sizes))
	s.named = distinct(slices.Concat(s.named, t.named))
	s.rsa = s.rsa.or(t.rsa)
	s.doubt = distinct(slices.Concat(s.doubt, t.doubt))
	s.ecOnly = s.ecOnly || t.ecOnly
	s.unlisted = s.unlisted || t.unlisted
}
