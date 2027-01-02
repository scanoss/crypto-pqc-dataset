// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strconv"
	"strings"
)

// The curve, size, padding and operation fields of a finding do not say which
// of its algorithms they are about. This file gives each fact to the statement
// it fits, or to all it fits as a doubt.

// open lists the algorithms the finding's other fields can state facts about.
func (in *finding) open() []*statement {
	var out []*statement
	for i := range in.algorithms {
		if !in.algorithms[i].closed {
			out = append(out, &in.algorithms[i])
		}
	}
	return out
}

// doubtAll marks every algorithm for a fact that fits none of them.
func (in *finding) doubtAll(f Fact) {
	for i := range in.algorithms {
		in.algorithms[i].doubt = append(in.algorithms[i].doubt, f)
	}
}

// doubtIdentity marks the algorithms a stray curve contradicts: all but those
// whose own curve is unknown, and their date inferred, already.
func (in *finding) doubtIdentity() {
	for i := range in.algorithms {
		if s := &in.algorithms[i]; !s.onCurve() || len(s.curves) > 0 {
			s.doubt = append(s.doubt, FactIdentity)
		}
	}
}

// attachCurves gives each curve, "" for an unknown one, to the algorithms that
// can use it or, when none can, to every one it contradicts. Each of several
// algorithms may not be the one meant.
func (in *finding) attachCurves(curves []string) {
	all := slices.DeleteFunc(in.open(), func(s *statement) bool { return !s.onCurve() })
	for _, curve := range curves {
		claim := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return !s.canUse(curve) })
		if len(claim) == 0 {
			claim = all
		}
		if len(claim) == 0 {
			in.doubtIdentity()
		}
		for _, s := range claim {
			s.curves = append(s.curves, curve)
			if len(claim) > 1 {
				s.curves = append(s.curves, "")
			}
		}
	}
}

// attachGroups gives the groups of the parameter set to the algorithms on one.
func (in *finding) attachGroups(groups []string) {
	for _, s := range in.open() {
		if s.canHaveGroup() {
			s.groups = distinct(append(s.groups, groups...))
		}
	}
}

// states reports a size that a curve or a group the finding names has.
func (in *finding) states(n int) bool {
	return slices.ContainsFunc(in.algorithms, func(s statement) bool { return s.hasSize(n) })
}

// keySizes lists the sizes the metadata gives for a key. The size of other
// material, such as a nonce or a signature, says nothing about the key.
func keySizes(metadata map[string]string) []int {
	sizes := []int{positive(metadata["keyLength"]), capturedSize(metadata)}
	if aboutKey(metadata) {
		sizes = append(sizes, positive(metadata["materialSize"]))
	}
	return distinct(sizes)
}

// minCapturedBits is the smallest captured number read as bits: 512 is also
// the bytes of a 4096-bit key.
const minCapturedBits = 1024

// capturedSize reads keyLengthCapture, the source text of the argument that
// sets a key's size: "2048", but also "bits" or "2 * 1024". It counts only on a
// finding that is RSA and nothing else, as a plain decimal number of bits. It
// is 0 on any other, whose size stays unknown.
func capturedSize(metadata map[string]string) int {
	text := metadata["keyLengthCapture"]
	n := positive(text)
	if strconv.Itoa(n) != text || n < minCapturedBits || !modulusSize(n) || !isRSAKey(metadata) {
		return 0
	}
	return n
}

// isRSAKey reports a finding that only makes or names an RSA key: every name it
// has is an RSA one, and no field speaks of another algorithm or use.
func isRSAKey(metadata map[string]string) bool {
	primitive, operation := metadata["algorithmPrimitive"], metadata["operation"]
	if (primitive != "pke" && primitive != primitiveSignature) || (operation != "" && operation != "keygen") || !aboutKey(metadata) {
		return false
	}
	for _, key := range slices.Concat(curveFields, []string{"classicalAlgorithm", "protocolCipherSuites", "certificateAlgorithm", "signatureAlgorithm"}) {
		if metadata[key] != "" {
			return false
		}
	}
	if set := metadata[parameterField]; set != "" && set != metadata["keyLengthCapture"] {
		return false
	}
	for _, key := range ownNames {
		name := metadata[key]
		if name == "" {
			continue
		}
		// The whole name, not a part of it. "RSA/EC" is an alias for two options.
		if f, _, ok := Resolve(name); !ok || f.Name != familyRSA || strings.Contains(name, "/") {
			return false
		}
	}
	return true
}

// aboutKey reports whether the material of the finding, if it has any, is a key.
func aboutKey(metadata map[string]string) bool {
	kind := metadata["materialType"]
	return kind == "" || strings.Contains(strings.ToLower(kind), "key")
}

// attachSizes gives each key size to the algorithms it can be about.
func (in *finding) attachSizes(metadata map[string]string) {
	for _, n := range keySizes(metadata) {
		in.attachSize(n)
	}
}

// attachSize gives a size to the algorithms it can be about. One that a curve,
// a group or a cipher of the finding has is theirs.
func (in *finding) attachSize(n int) {
	if n == 0 || in.states(n) || slices.Contains(in.cipherBits, n) {
		return
	}
	all := in.open()
	claim := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return !s.canHaveSize(n) })
	if len(claim) == 0 && len(all) == 1 && all[0].onModulus() {
		claim = all // an odd modulus
	}
	if len(claim) == 0 || (claim[0].onModulus() && n < minModulus) {
		in.doubtAll(FactKeyBits)
	}
	for _, s := range claim {
		s.sizes = append(s.sizes, n)
		if len(claim) > 1 {
			s.sizes = append(s.sizes, 0)
		}
	}
}

// attachPadding gives the padding and the use to the RSA algorithms.
func (in *finding) attachPadding(metadata map[string]string) {
	stated := evidenceIn(metadata["algorithmPadding"]).or(evidenceIn(metadata["padding"])).or(useIn(metadata))
	for _, s := range in.open() {
		if s.family == familyRSA {
			s.rsa = s.rsa.or(stated)
		}
	}
}
