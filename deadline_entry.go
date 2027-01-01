// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"regexp"
	"slices"
	"strings"
)

// partsNamed splits one name into its algorithms.
func partsNamed(name string) []classicalPart { return partsOfName(name, false, mustClassical()) }

// readEntry reads one entry: a hybrid, or each classical algorithm it names
// with the facts its own spelling states.
func (in *finding) readEntry(field, name string, parts []classicalPart, alone bool) {
	if h, ok := hybridOf(familiesOf(algorithmReading{parts: parts})); ok {
		in.hybrids = append(in.hybrids, namedHybrid{h, field, name})
		return
	}
	entry, key := finding{}, ecKey{curves: curvesSpelled(name)}
	for i := range parts {
		switch p := &parts[i]; {
		case p.family.PQCStatus == Safe:
			in.safe = in.safe || (alone && slices.Contains(ownNames, field))
		case p.family.PQCStatus == NotApplicable && !mustTLS().macs[p.family.Name]:
			in.cipherBits = append(in.cipherBits, cipherBitsOf(p)...)
		case p.family.PQCStatus != Vulnerable:
		case p.family.Name == familyEC || curveFamilies[p.family.Name]:
			key.read(p)
		default:
			s := statementOf(&p.family, p.run)
			if s.family == familyRSA {
				s.rsa, s.unlisted = evidenceIn(name), iso9796.MatchString(name)
			}
			entry.add(&s)
		}
	}
	entry.useKeyTransport(parts)
	entry.useGroupForMQV()
	if len(entry.algorithms) == 0 {
		entry.algorithms = key.statements(name)
	}
	entry.attachCurves(key.curves)
	entry.attachNamedSizes(name)
	in.take(&entry, field, alone)
}

// ecKey is what an entry says of an elliptic-curve key beside its algorithms.
type ecKey struct {
	curves []string
	// word is set by "EC", and operation by the name of a computation on a
	// curve, such as "hash-to-curve", which is neither a key nor its use.
	word, operation bool
}

func (k *ecKey) read(p *classicalPart) {
	if len(curvesSpelled(p.run)) == 0 {
		k.word = k.word || ecWords[normalize(p.run)]
		k.operation = k.operation || !ecWords[normalize(p.run)]
	}
}

var ecWords = map[string]bool{"EC": true, "ECC": true}

// statements gives the key of an entry that names no other algorithm. In
// "ECDSA-P384", "EC-Schnorr" or "EC-ElGamal" the curve or the word is about the
// algorithm beside it.
func (k *ecKey) statements(name string) []statement {
	switch {
	case k.operation:
		return []statement{{family: familyEC, unlisted: true}}
	case k.word || len(k.curves) > 0:
		return []statement{{family: familyEC, curves: k.curves, group: isIKEGroup(name)}}
	}
	return nil
}

// isIKEGroup reports an IKE group number, which is a curve's or a DH group's.
func isIKEGroup(name string) bool { return strings.HasPrefix(normalize(name), familyDH) }

// take adds the algorithms of an entry of a field, alone in it or not.
func (in *finding) take(entry *finding, field string, alone bool) {
	for i := range entry.algorithms {
		s := &entry.algorithms[i]
		s.field, s.closed = field, s.closed || isOtherAsset(field)
		s.label = alone && len(entry.algorithms) == 1 && slices.Contains(ownNames, field)
		in.algorithms = append(in.algorithms, *s)
	}
}

// useKeyTransport states the scheme of a suite whose key exchange is RSA. By
// RFC 5246 Sec. 7.4.7.1 its premaster secret is encrypted with
// RSAES-PKCS1-v1_5, whatever the size of the key.
func (in *finding) useKeyTransport(parts []classicalPart) {
	if !slices.ContainsFunc(parts, func(p classicalPart) bool { return p.component == mustTLS().keyTransportMarker }) {
		return
	}
	for i := range in.algorithms {
		if s := &in.algorithms[i]; s.family == familyRSA {
			s.closed, s.rsa = true, rsaEvidence{pkcs1: true, encrypts: true}
		}
	}
}

// statementOf gives the algorithm one run of a name spells.
func statementOf(f *Family, run string) statement {
	s := statement{family: f.Name}
	if !s.onCurve() && !s.canHaveGroup() {
		return s
	}
	s.groups = groupsIn(run)
	curves := curvesSpelled(run)
	switch {
	case s.family == familyDH && len(curves) > 0:
		s.family = familyECDH
	case s.family == familyDH:
		s.finite = strings.Contains(normalize(run), "FF")
	case s.family == familyMQV:
		s.ecOnly = strings.Contains(normalize(run), "ECMQV")
	}
	if s.onCurve() {
		s.curves, s.group = curves, len(curves) > 0 && isIKEGroup(run)
	}
	return s
}

// hybridOf gives the hybrid the families of one entry are.
func hybridOf(families []Family) (Family, bool) {
	has := func(s Status) int { return slices.IndexFunc(families, func(f Family) bool { return f.PQCStatus == s }) }
	if i := has(Hybrid); i >= 0 {
		return families[i], true
	}
	if has(Safe) < 0 || has(Vulnerable) < 0 {
		return Family{}, false
	}
	h, _, ok := Resolve(hybridFamily)
	return h, ok
}

// add adds an algorithm of an entry, as more facts of the one it already names.
func (in *finding) add(s *statement) {
	for i := range in.algorithms {
		if t := &in.algorithms[i]; t.family == s.family {
			t.merge(s)
			return
		}
	}
	in.algorithms = append(in.algorithms, *s)
}

func (in *finding) drop(i int) { in.algorithms = slices.Delete(in.algorithms, i, i+1) }

// useGroupForMQV gives MQV the finite-field group its name spells: "MQV-ffdhe3072".
func (in *finding) useGroupForMQV() {
	mqv := slices.IndexFunc(in.algorithms, func(s statement) bool { return s.family == familyMQV })
	dh := slices.IndexFunc(in.algorithms, func(s statement) bool { return s.family == familyDH && len(s.groups) > 0 })
	if mqv >= 0 && dh >= 0 {
		in.algorithms[mqv].groups = in.algorithms[dh].groups
		in.drop(dh)
	}
}

var (
	dottedID   = regexp.MustCompile(`\d\.\d+\.\d`)
	sizeNumber = regexp.MustCompile(`\d+`)
	// keyLabel is an algorithm and a number with nothing else: "RSA-2048".
	keyLabel = regexp.MustCompile(`^[A-Za-z]+[-_ ]?\d+$`)
)

// numbersIn lists the numbers of a name, none for an object identifier.
func numbersIn(name string) []int {
	if dottedID.MatchString(name) {
		return nil
	}
	numbers := sizeNumber.FindAllString(name, -1)
	out := make([]int, 0, len(numbers))
	for _, number := range numbers {
		out = append(out, positive(number))
	}
	return out
}

// cipherBitsOf lists the key sizes a cipher's name can mean. ChaCha20 has one
// size and never spells it.
func cipherBitsOf(p *classicalPart) []int {
	if strings.Contains(p.family.Name, "ChaCha20") {
		return []int{256}
	}
	return numbersIn(p.run)
}

// attachNamedSizes reads the sizes the entry's name spells.
func (in *finding) attachNamedSizes(name string) {
	for _, n := range numbersIn(name) {
		if n == minModulus || !modulusSize(n) || in.states(n) { // 512 is a digest's
			continue
		}
		for i := range in.algorithms {
			switch s := &in.algorithms[i]; {
			case s.onModulus() && keyLabel.MatchString(name):
				s.sizes = append(s.sizes, n)
			case s.onModulus() || s.family == familyMQV:
				s.named = append(s.named, n)
			}
		}
	}
}
