// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// NISTDeadline needs more than an asset's public facts: which algorithms the
// metadata states, and which facts belong to which. One rule holds here: a date
// is certain only when every fact behind it belongs to the algorithm it dates
// and can be that algorithm's. A fact that fits several algorithms, contradicts
// one or fits none makes the date the earliest the stated algorithm can have,
// inferred. A fact never changes which algorithm is dated.

// datesRead is what AssetFromMetadata read for NISTDeadline.
type datesRead struct {
	algorithms []statement
	// facts are the public facts of the asset and its parts when it was read: an
	// asset whose caller changed one is dated by its public fields.
	facts []datedFacts
}

type datedFacts struct {
	family, curve, group string
	bits, parts          int
	dates                *datesRead // of a part
}

func factsNow(a *Asset) []datedFacts {
	out := make([]datedFacts, 0, len(a.Parts)+1)
	out = append(out, datedFacts{a.Family.Name, a.Curve.Name, a.DHGroup.Name, a.KeyBits, len(a.Parts), nil})
	for i := range a.Parts {
		p := &a.Parts[i]
		out = append(out, datedFacts{p.Family.Name, p.Curve.Name, p.DHGroup.Name, p.KeyBits, len(p.Parts), p.dates})
	}
	return out
}

// statement is one classical algorithm the metadata states and the facts that
// can be its own. Several values of one fact leave it unknown.
type statement struct {
	family, field string
	// label is set on the only algorithm of a field that names the asset.
	label bool
	// closed is set on an algorithm no other field states a fact about: a
	// certificate's signature algorithm, or the RSA key transport of a suite.
	closed bool
	// ecOnly is set on ECMQV, which has no finite-field group.
	ecOnly bool
	// group is set on an elliptic-curve group spelled as an IKE number, "DH19",
	// which the label familyDH repeats; finite on a label that rules it out, "FFDH".
	group, finite bool
	// curves holds "" for an unknown curve beside the known ones, sizes 0.
	curves, groups []string
	sizes          []int
	// named are the sizes only the name gives: "RSA-2048".
	named []int
	rsa   rsaEvidence
	// doubt lists what the facts that do not fit leave unknown.
	doubt []Fact
}

// namedHybrid is a hybrid a field names, which has no date of its own.
type namedHybrid struct {
	family          Family
	field, spelling string
}

// finding is what the metadata states: algorithms in use, hybrids and the key
// sizes of the ciphers beside them.
type finding struct {
	algorithms []statement
	hybrids    []namedHybrid
	cipherBits []int
	// safe is set when a field names the asset after a quantum-safe algorithm.
	safe bool
}

// rsaScheme tells apart the RSA scheme NIST dates on its own; empty is any other.
type rsaScheme string

const (
	// schemePKCS1Encryption is RSA PKCS #1 v1.5 encryption or key transport.
	schemePKCS1Encryption rsaScheme = "pkcs1-v1_5-encryption"
	// schemePKCS1 is PKCS #1 v1.5 with nothing to tell encryption from signatures.
	schemePKCS1 rsaScheme = "pkcs1-v1_5"
)

// rsaEvidence is what the metadata says about the scheme of an RSA algorithm.
type rsaEvidence struct {
	pkcs1, other    bool // PKCS #1 v1.5, and OAEP or PSS
	encrypts, signs bool
	// useUnsure is set when the stated use can be another algorithm's.
	useUnsure bool
}

func (e rsaEvidence) or(f rsaEvidence) rsaEvidence {
	return rsaEvidence{
		e.pkcs1 || f.pkcs1, e.other || f.other, e.encrypts || f.encrypts, e.signs || f.signs, e.useUnsure || f.useUnsure,
	}
}

// schemes lists the schemes the evidence supports.
func (e rsaEvidence) schemes() []rsaScheme {
	if !e.pkcs1 {
		return []rsaScheme{""}
	}
	var out []rsaScheme
	if e.encrypts {
		out = append(out, schemePKCS1Encryption)
	}
	if e.signs || e.other {
		out = append(out, "") // a signature has the dates of any other scheme
	}
	if e.useUnsure || (!e.encrypts && (e.other || !e.signs)) {
		out = append(out, schemePKCS1)
	}
	return out
}

// nameField is the metadata field with the finding's own spelling.
const nameField = "algorithmName"

const (
	familyDH    = "DH"
	familyEC    = "EC"
	familyECDH  = "ECDH"
	familyECDSA = "ECDSA"
	familyMQV   = "MQV"
)

// curveClassesOf are the families NIST dates by curve, with the classes of
// curve each can use.
var curveClassesOf = map[string][]CurveClass{
	familyEC:    {Weierstrass, PairingFriendly, Montgomery, Edwards},
	familyECDSA: {Weierstrass, PairingFriendly},
	familyECDH:  {Weierstrass, PairingFriendly, Montgomery},
	familyMQV:   {Weierstrass, PairingFriendly},
	"EdDSA":     {Edwards},
}

// curveFamilies are the families that are an elliptic-curve key on a curve NIST
// does not date, each with such a curve.
var curveFamilies = map[string]string{"secp256k1": "secg/secp256k1", "Brainpool": "brainpool/brainpoolP256r1"}

// minModulus is the smallest size read as a modulus beside other readings: a
// smaller number is a curve's, a digest's or a cipher's.
const minModulus = 512

func modulusSize(n int) bool { return n >= minModulus && n%8 == 0 }

func curveNamed(name string) Curve {
	c, _ := mustLoad().curves.lookup(name)
	return c
}

func (s *statement) onCurve() bool { return curveClassesOf[s.family] != nil }

// canUse reports whether the algorithm exists on a curve; "" is any curve.
func (s *statement) canUse(curve string) bool {
	return curve == "" || slices.Contains(curveClassesOf[s.family], curveNamed(curve).Class)
}

// canHaveSize reports whether a size can be the algorithm's: a modulus, or the
// size of a curve it can use.
func (s *statement) canHaveSize(n int) bool {
	if (modulusFamilies[s.family] || (s.family == familyMQV && !s.ecOnly)) && modulusSize(n) {
		return true
	}
	rows := mustLoad().curves.rows
	return s.onCurve() && len(s.groups) == 0 &&
		slices.ContainsFunc(rows, func(c Curve) bool {
			return slices.Contains(curveClassesOf[s.family], c.Class) && curveHasSize(c, n)
		})
}

// curveHasSize reports a key size of the curve: its bits, or those of its
// encoding, a whole number of bytes, with one more on Ed448 (RFC 8032).
// Curve25519 and edwards25519 are also given as 255 bits.
func curveHasSize(c Curve, n int) bool {
	return n == c.Bits || n == (c.Bits+7)/8*8 || (n == 255 && c.Bits == 256 && c.Class != Weierstrass) ||
		(n == 456 && c.Name == "other/Ed448")
}

// readDates reads the metadata of an asset of family f. tls are the parts of a
// TLS finding, nil on any other; curves are its fieldCurves, which the parts of
// a list share.
func readDates(metadata map[string]string, f Family, tls []tlsPart, curves []string) []statement {
	var in finding
	if tls != nil {
		in.readTLS(tls)
	} else {
		in.readFields(metadata, f)
	}
	if len(in.algorithms) == 0 && len(in.hybrids) == 0 && f.PQCStatus == Vulnerable {
		in.algorithms = []statement{{family: f.Name}}
	}
	in.mergeLabels()
	in.attachCurves(curves)
	in.attachSizes(metadata)
	in.attachPadding(metadata)
	return in.algorithms
}

// readFields reads the asset's own names, and a certificate's signature
// algorithm when the family comes from there.
func (in *finding) readFields(metadata map[string]string, f Family) {
	own := map[string]string{"classicalAlgorithm": metadata["classicalAlgorithm"]}
	for _, key := range ownNames {
		own[key] = metadata[key]
	}
	keys := ownNames
	if o, ok := familyOf(own); !ok || o.Name != f.Name {
		keys = familySources
	}
	for _, key := range keys {
		names := algorithmsIn(oidPrefix.ReplaceAllString(metadata[key], ""))
		for _, name := range names {
			in.readEntry(key, name, partsNamed(name), len(names) == 1)
		}
	}
}

// readTLS reads the entries of a TLS finding that are in use.
func (in *finding) readTLS(parts []tlsPart) {
	entries := map[string]int{}
	for i := range parts {
		entries[parts[i].field]++
	}
	for i := range parts {
		p := &parts[i]
		alone := entries[p.field] == 1
		switch r := p.reading.(type) {
		case suiteReading:
			in.readEntry(p.field, p.spelling, partsOfSuite(r.components), false)
		case algorithmReading:
			names := algorithmsIn(p.spelling)
			if len(names) == 1 {
				in.readEntry(p.field, p.spelling, r.parts, alone)
				continue
			}
			for _, name := range names {
				in.readEntry(p.field, name, partsNamed(name), false)
			}
		case unknownReading: // may be a curve no family has as an alias
			in.readEntry(p.field, p.spelling, nil, alone)
		}
	}
}

// partsNamed splits one name into its algorithms.
func partsNamed(name string) []classicalPart {
	parts := partsOfName(name, false, mustClassical())
	if !slices.ContainsFunc(parts, func(p classicalPart) bool { return p.family.PQCStatus == Vulnerable }) {
		if f, ok := familyOf(map[string]string{nameField: name}); ok {
			parts = append(parts, classicalPart{family: f, run: name})
		}
	}
	return parts
}

// readEntry reads one entry: a hybrid, or each classical algorithm it names
// with the facts its own spelling states.
func (in *finding) readEntry(field, name string, parts []classicalPart, alone bool) {
	if h, ok := hybridOf(familiesOf(algorithmReading{parts: parts})); ok {
		in.hybrids = append(in.hybrids, namedHybrid{h, field, name})
		return
	}
	entry := finding{}
	curves := curvesSpelled(name)
	for i := range parts {
		switch p := &parts[i]; {
		case p.family.PQCStatus == Safe:
			in.safe = in.safe || (alone && slices.Contains(ownNames, field))
		case p.family.PQCStatus == NotApplicable && !mustTLS().macs[p.family.Name]:
			in.cipherBits = append(in.cipherBits, numbersIn(p.run)...)
		case p.family.PQCStatus != Vulnerable, p.family.Name == familyEC && len(curvesSpelled(p.run)) > 0:
			// The second is a curve of the algorithm beside it.
		default:
			s := statementOf(&p.family, p.run)
			if s.family == familyRSA {
				s.rsa = evidenceIn(name)
			}
			entry.add(&s)
		}
	}
	entry.useKeyTransport(parts)
	if len(entry.algorithms) == 0 && len(curves) > 0 {
		entry.algorithms, curves = []statement{{family: familyEC, curves: curves}}, nil
	}
	entry.useGroupForMQV()
	entry.attachCurves(curves)
	entry.attachNamedSizes(name)
	in.take(&entry, field, alone)
}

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
	s := statement{family: f.Name, curves: curvesSpelled(run)}
	d := mustLoad()
	for _, i := range d.dhGroups.all(run) {
		s.groups = append(s.groups, d.dhGroups.rows[i].Name)
	}
	switch curve := curveFamilies[f.Name]; {
	case curve != "":
		s.family = familyEC
		if len(s.curves) == 0 {
			s.curves = []string{curve}
		}
	case f.Name == familyDH && len(s.curves) > 0:
		s.family = familyECDH
	case f.Name == familyDH:
		s.finite = strings.Contains(normalize(run), "FF")
	case f.Name == familyMQV:
		s.ecOnly = strings.Contains(normalize(run), "ECMQV")
	case !s.onCurve():
		s.curves = nil
	}
	s.group = len(s.curves) > 0 && strings.HasPrefix(normalize(run), familyDH)
	return s
}

// statementOfAsset reads the public facts of an asset a caller built or
// changed by the same rule as metadata.
func statementOfAsset(a *Asset) statement {
	in := finding{algorithms: []statement{{family: a.Family.Name}}}
	s := &in.algorithms[0]
	if curve := curveFamilies[a.Family.Name]; curve != "" {
		s.family, s.curves = familyEC, []string{curve}
	}
	switch {
	case a.DHGroup.Name == "":
	case s.family == familyDH || s.family == familyMQV:
		s.groups = []string{a.DHGroup.Name}
	default:
		in.doubtAll(FactIdentity)
	}
	if a.Curve.Name != "" {
		in.attachCurves([]string{a.Curve.Name})
	}
	in.attachSize(a.KeyBits)
	s.rsa.pkcs1 = a.scheme != ""
	s.rsa.encrypts = a.scheme == schemePKCS1Encryption
	return *s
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

func (s *statement) merge(t *statement) {
	s.curves = distinct(slices.Concat(s.curves, t.curves))
	s.groups = distinct(slices.Concat(s.groups, t.groups))
	s.sizes = distinct(slices.Concat(s.sizes, t.sizes))
	s.named = distinct(slices.Concat(s.named, t.named))
	s.rsa = s.rsa.or(t.rsa)
	s.doubt = distinct(slices.Concat(s.doubt, t.doubt))
	s.ecOnly = s.ecOnly || t.ecOnly
}

func (s *statement) bare() bool {
	return len(s.curves)+len(s.groups)+len(s.named)+len(s.doubt) == 0 && s.rsa == (rsaEvidence{})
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

// mergeLabels makes one algorithm of the labels that name the same one
// ("RSA" and "RSA-2048"), drops a label with no facts that another field
// spells out, and then the classical label of a hybrid.
func (in *finding) mergeLabels() {
	for i := 0; i < len(in.algorithms); i++ {
		s := &in.algorithms[i]
		if s.label && (in.mergeLabel(i) || in.isHalf(s)) {
			in.drop(i)
			i--
		}
	}
	in.doubtLabels()
	seen := map[string]bool{}
	in.algorithms = slices.DeleteFunc(in.algorithms, func(s statement) bool {
		s.field, s.label = "", false
		key := fmt.Sprint(s)
		again := seen[key]
		seen[key] = true
		return again
	})
}

// doubtLabels marks labels that name the asset after different algorithms: one
// of them is wrong. A curve's name beside an algorithm on curves is no other one.
func (in *finding) doubtLabels() {
	var labels []*statement
	families, onCurve := map[string]bool{}, false
	for i := range in.algorithms {
		if s := &in.algorithms[i]; s.label && !s.closed {
			labels = append(labels, s)
			families[s.family] = true
			onCurve = onCurve || (s.onCurve() && s.family != familyEC)
		}
	}
	if onCurve {
		delete(families, familyEC)
	}
	if len(families) > 1 || in.safe {
		for _, s := range labels {
			s.doubt = append(s.doubt, FactIdentity)
		}
	}
}

// mergeLabel reports whether other fields say all that label i does.
func (in *finding) mergeLabel(i int) bool {
	s := &in.algorithms[i]
	same, curves, others := in.beside(s)
	if !s.bare() {
		if len(same) != 1 || !same[0].label || same[0].closed {
			return false
		}
		same[0].merge(s)
		return true
	}
	if s.family == familyEC {
		return len(same) > 0 || others
	}
	if s.onCurve() && !others { // else the curves may be the other algorithm's
		for _, t := range curves {
			t.family = s.family
		}
		same = append(same, curves...)
	}
	return len(same) > 0
}

// beside lists the algorithms of other fields that can be the one s labels: of
// its family, and keys that only name a curve. others is set when a different
// algorithm on curves is among them.
func (in *finding) beside(s *statement) (same, curves []*statement, others bool) {
	for j := range in.algorithms {
		t := &in.algorithms[j]
		if t.field == s.field || isOtherAsset(t.field) {
			continue
		}
		switch {
		case t.family == s.family, t.group && s.family == familyDH && !s.finite:
			same = append(same, t)
		case t.family == familyEC:
			curves = append(curves, t)
		default:
			others = others || t.onCurve()
		}
	}
	return same, curves, others
}

// isHalf reports a label that only names the classical half of a hybrid in
// another field. An algorithm listed beside a hybrid is a fallback instead.
func (in *finding) isHalf(s *statement) bool {
	if s.field == nameField || len(s.groups)+len(s.named) > 0 {
		return false
	}
	return slices.ContainsFunc(in.hybrids, func(h namedHybrid) bool {
		if h.field == s.field || slices.ContainsFunc(s.curves, func(c string) bool { return c != h.family.Curve }) {
			return false
		}
		signature, spelled := h.family.Name == "Composite-ML-DSA", false
		for _, f := range familiesOf(algorithmReading{parts: partsNamed(h.spelling)}) {
			signature = signature || (f.PQCStatus == Safe && strings.HasSuffix(f.Name, "DSA"))
			spelled = spelled || f.Name == s.family
		}
		return spelled || s.family == familyEC || (s.family == familyECDH && !signature) ||
			((s.family == familyECDSA || s.family == "EdDSA") && signature)
	})
}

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

// oidPrefix is the URN or label before a dotted identifier.
var oidPrefix = regexp.MustCompile(`(?i)\b(?:urn:)?oid:\s*`)

// curvePlaceholders are words producers write for a curve they do not know.
var curvePlaceholders = map[string]bool{
	"": true, "UNKNOWN": true, "NONE": true, "NULL": true, "NIL": true, "NA": true,
	"UNSPECIFIED": true, "UNDEFINED": true, "UNNAMED": true,
}

// fieldCurves lists the curves the curve fields state, "" for a spelling that
// names none.
func fieldCurves(metadata map[string]string) []string {
	var out []string
	for _, key := range curveFields {
		for _, v := range listSeparators.Split(oidPrefix.ReplaceAllString(metadata[key], ""), -1) {
			if curvePlaceholders[normalize(v)] {
				continue
			}
			curves := curvesSpelled(v)
			_, hybrids, _ := mustLoad().curveRuns(splitName(v))
			for i := range hybrids {
				curves = append(curves, hybrids[i].Curve)
			}
			if len(curves) == 0 {
				curves = []string{""}
			}
			out = append(out, curves...)
		}
	}
	return distinct(out)
}

// attachCurves gives each curve, "" for an unknown one, to the algorithms it
// can be about: none when a name already spells it, every one that can use it
// or, when none can, every one it contradicts.
func (in *finding) attachCurves(curves []string) {
	all := slices.DeleteFunc(in.open(), func(s *statement) bool { return !s.onCurve() })
	known := make([]string, 0, len(all)+len(in.hybrids))
	bare := map[*statement]bool{}
	for _, s := range all {
		known = append(known, s.curves...)
		bare[s] = len(s.curves)+len(s.groups) == 0
	}
	for i := range in.hybrids {
		known = append(known, in.hybrids[i].family.Curve)
	}
	for _, curve := range curves {
		if curve != "" && slices.Contains(known, curve) {
			continue
		}
		claim := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return !s.canUse(curve) })
		if len(claim) == 0 {
			claim = all
		}
		if len(claim) == 0 {
			in.doubtIdentity()
		}
		for _, s := range claim {
			s.curves = append(s.curves, curve)
			if bare[s] && len(claim) > 1 {
				s.curves = append(s.curves, "")
			}
		}
	}
}

// attachNamedSizes reads the sizes the entry's name spells.
func (in *finding) attachNamedSizes(name string) {
	for _, n := range numbersIn(name) {
		if n == minModulus || !modulusSize(n) || in.states(n) { // 512 is a digest's
			continue
		}
		for i := range in.algorithms {
			if s := &in.algorithms[i]; modulusFamilies[s.family] || s.family == familyMQV {
				s.named = append(s.named, n)
			} else {
				s.doubt = append(s.doubt, FactKeyBits)
			}
		}
	}
}

// states reports a size that a curve or a group the finding names has.
func (in *finding) states(n int) bool {
	has := func(curve string) bool { return curve != "" && curveHasSize(curveNamed(curve), n) }
	for i := range in.algorithms {
		s := &in.algorithms[i]
		if slices.ContainsFunc(s.curves, has) || slices.Contains(groupBits(s.groups), n) {
			return true
		}
	}
	return slices.ContainsFunc(in.hybrids, func(h namedHybrid) bool { return has(h.family.Curve) })
}

func groupBits(groups []string) []int {
	out := make([]int, 0, len(groups))
	for _, name := range groups {
		g, _ := ResolveDHGroup(name)
		out = append(out, g.Bits)
	}
	return out
}

// attachSizes reads the size fields.
func (in *finding) attachSizes(metadata map[string]string) {
	for _, n := range distinct([]int{positive(metadata["keyLength"]), positive(metadata["materialSize"])}) {
		in.attachSize(n)
	}
}

// attachSize gives a size to the algorithms it can be about. One that a curve,
// a group or a cipher of the finding has is theirs.
func (in *finding) attachSize(n int) {
	if n == 0 || in.states(n) {
		return
	}
	all := in.open()
	if spelled := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return !slices.Contains(s.named, n) }); len(spelled) > 0 {
		for _, s := range spelled {
			s.sizes = append(s.sizes, n)
		}
		return
	}
	if slices.Contains(in.cipherBits, n) {
		return
	}
	claim := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return !s.canHaveSize(n) })
	if len(claim) == 0 && len(all) == 1 && modulusFamilies[all[0].family] {
		claim = all // an odd modulus
	}
	if len(claim) == 0 || (modulusFamilies[claim[0].family] && n < minModulus) {
		in.doubtAll(FactKeyBits)
	}
	for _, s := range claim {
		s.sizes = append(s.sizes, n)
		if len(claim) > 1 {
			s.sizes = append(s.sizes, 0)
		}
	}
}

var (
	dottedID    = regexp.MustCompile(`\d\.\d+\.\d`)
	sizeNumber  = regexp.MustCompile(`\d+`)
	pkcs1Scheme = regexp.MustCompile(`(?i)pkcs[#_\-\s]*1(?:\D|$)|rsa1[_.\-]5`)
	otherScheme = regexp.MustCompile(`(?i)oaep|pss|pkcs[#_\-\s]*1[_\-\s]*v2`)
	encryptUse  = regexp.MustCompile(`(?i)encrypt|decrypt|encaps|decaps|wrap|transport|encipher|decipher`)
	signUse     = regexp.MustCompile(`(?i)sign|verif`)
	encryptName = regexp.MustCompile(`(?i)rsaes|rsa1[_.\-]5`)
	// PKCS #1 v1.5 takes a digest to sign and none to encrypt.
	signName = regexp.MustCompile(`(?i)rsassa|sha|md[245]|ripemd`)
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

// evidenceIn reads what an RSA name or padding says of its scheme and use.
func evidenceIn(name string) rsaEvidence {
	other := otherScheme.MatchString(name)
	return rsaEvidence{
		pkcs1: !other && pkcs1Scheme.MatchString(name), other: other,
		encrypts: encryptName.MatchString(name), signs: signName.MatchString(name),
	}
}

// attachPadding gives the padding fields to the RSA algorithms and reads the
// use of PKCS #1 v1.5 from the operation and the primitive. The primitive
// "pke" says nothing: producers write it on every RSA finding.
func (in *finding) attachPadding(metadata map[string]string) {
	all := in.open()
	rsa := slices.DeleteFunc(slices.Clone(all), func(s *statement) bool { return s.family != familyRSA })
	padding := evidenceIn(metadata["algorithmPadding"]).or(evidenceIn(metadata["padding"]))
	if padding.pkcs1 && len(rsa) > 1 {
		padding.other = true // it is the padding of one of them
	}
	operation, primitive := metadata["operation"], strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"]))
	use := rsaEvidence{
		encrypts: encryptUse.MatchString(operation) || primitive == "kem" || primitive == "key-wrap",
		signs:    signUse.MatchString(operation) || primitive == "signature",
	}
	shared := (use.encrypts || use.signs) && (len(all) > 1 || len(in.cipherBits) > 0)
	for _, s := range rsa {
		use.useUnsure = shared && !s.rsa.encrypts && !s.rsa.signs
		s.rsa = s.rsa.or(padding).or(use)
	}
}

// candidates lists the assets the algorithm can be, one for each value its
// facts can have, and what is unknown when they are several.
func (s *statement) candidates(p *profile) (out []Asset, doubt []Fact) {
	f, _, _ := Resolve(s.family)
	doubt = slices.Clone(s.doubt)
	known := finding{algorithms: []statement{{groups: s.groups}}}
	unknownCurve := false
	for _, name := range distinct(s.curves) {
		if name == "" || !s.canUse(name) {
			unknownCurve = true
			continue
		}
		known.algorithms[0].curves = append(known.algorithms[0].curves, name)
		out = append(out, Asset{Family: f, Curve: curveNamed(name)})
	}
	for _, name := range distinct(s.groups) {
		g, _ := ResolveDHGroup(name)
		out = append(out, Asset{Family: f, DHGroup: g, KeyBits: g.Bits})
	}
	stated := len(out)
	sizes, stray := s.otherSizes(p, &known, stated > 0)
	for _, n := range sizes {
		out = append(out, Asset{Family: f, KeyBits: n})
	}
	if stray {
		doubt = append(doubt, FactKeyBits)
	}
	sized := len(out) > stated
	if len(out) == 0 || (unknownCurve && !sized) {
		out = append(out, Asset{Family: f})
	}
	if len(s.named) > 0 && len(s.sizes) == 0 {
		doubt = append(doubt, FactKeyBits) // only the name gives the size
	}
	if unknownCurve || len(out) > 1 {
		doubt = append(doubt, s.disputed())
	}
	return out, doubt
}

// otherSizes lists the sizes of the algorithm that its curves and groups do not
// have. stray is set for one no other curve or group has either, which dates
// nothing.
func (s *statement) otherSizes(p *profile, known *finding, stated bool) (sizes []int, stray bool) {
	f, _, _ := Resolve(s.family)
	for _, n := range distinct(slices.Concat(s.sizes, s.named)) {
		switch {
		case known.states(n), n == 0 && len(s.curves)+len(s.groups) > 0:
		case stated && !p.hasSize(&Asset{Family: f, KeyBits: n}):
			stray = true
		default:
			sizes = append(sizes, n)
		}
	}
	return sizes, stray
}

// disputed is the fact that several candidates of the algorithm differ in.
func (s *statement) disputed() Fact {
	switch {
	case len(s.curves) > 0:
		return FactCurve
	case len(s.groups) > 0:
		return FactDHGroup
	}
	return FactKeyBits
}

// soonest dates one algorithm: by its facts when they are certain, or by the
// soonest schedule they support, inferred.
func (p *profile) soonest(s *statement) (best schedule, found bool) {
	assets, doubt := s.candidates(p)
	schemes := []rsaScheme{""}
	if s.family == familyRSA {
		schemes = s.rsa.schemes()
	}
	if len(schemes) > 1 {
		doubt = append(doubt, FactOperation)
	}
	for _, scheme := range schemes {
		sized := assets
		plain := Asset{Family: assets[0].Family, scheme: scheme}
		if d, ok := p.schedule(&plain); ok && !d.inferred {
			sized = []Asset{plain} // disallowed whatever its size
			if len(schemes) == 1 {
				doubt = slices.DeleteFunc(doubt, func(f Fact) bool { return f == FactKeyBits })
			}
		}
		for i := range sized {
			one := sized[i]
			one.scheme = scheme
			if d, ok := p.schedule(&one); ok && (!found || d.sooner(&best)) {
				best, found = d, true
			}
		}
	}
	for _, f := range doubt {
		best.infer(f) // on no schedule it changes nothing
	}
	return best, found
}

// hasSize reports whether a curve or a modulus NIST dates has the size.
func (p *profile) hasSize(a *Asset) bool {
	_, ok := p.earliest(a, true)
	return ok
}

// infer marks a schedule as the earliest that could apply for want of a fact.
func (s *schedule) infer(missing Fact) {
	s.inferred = true
	if !slices.Contains(s.Missing, missing) {
		s.Missing = append(slices.Clone(s.Missing), missing)
		slices.Sort(s.Missing)
	}
}

// curveOIDs are the curves' object identifiers (SEC 2, RFC 5480, RFC 5639,
// RFC 8410, ANS X9.62). They are matched whole: normalize drops the dots, and
// other identifiers could then spell the same digits.
var curveOIDs = map[string]string{
	"1.2.840.10045.3.1.1": "nist/P-192",
	"1.2.840.10045.3.1.2": "x962/prime192v2",
	"1.2.840.10045.3.1.3": "x962/prime192v3",
	"1.2.840.10045.3.1.4": "x962/prime239v1",
	"1.2.840.10045.3.1.5": "x962/prime239v2",
	"1.2.840.10045.3.1.6": "x962/prime239v3",
	"1.2.840.10045.3.1.7": "nist/P-256",

	"1.2.840.10045.3.0.1": "x962/c2pnb163v1", "1.2.840.10045.3.0.2": "x962/c2pnb163v2", "1.2.840.10045.3.0.3": "x962/c2pnb163v3",
	"1.2.840.10045.3.0.4": "x962/c2pnb176w1", "1.2.840.10045.3.0.5": "x962/c2tnb191v1", "1.2.840.10045.3.0.6": "x962/c2tnb191v2",
	"1.2.840.10045.3.0.7": "x962/c2tnb191v3", "1.2.840.10045.3.0.10": "x962/c2pnb208w1", "1.2.840.10045.3.0.11": "x962/c2tnb239v1",
	"1.2.840.10045.3.0.12": "x962/c2tnb239v2", "1.2.840.10045.3.0.13": "x962/c2tnb239v3", "1.2.840.10045.3.0.16": "x962/c2pnb272w1",
	"1.2.840.10045.3.0.17": "x962/c2pnb304w1", "1.2.840.10045.3.0.18": "x962/c2tnb359v1", "1.2.840.10045.3.0.19": "x962/c2pnb368w1",
	"1.2.840.10045.3.0.20": "x962/c2tnb431r1",

	"1.3.132.0.1": "nist/K-163", "1.3.132.0.2": "secg/sect163r1", "1.3.132.0.3": "secg/sect239k1",
	"1.3.132.0.4": "secg/sect113r1", "1.3.132.0.5": "secg/sect113r2", "1.3.132.0.6": "secg/secp112r1",
	"1.3.132.0.7": "secg/secp112r2", "1.3.132.0.8": "secg/secp160r1", "1.3.132.0.9": "secg/secp160k1",
	"1.3.132.0.10": "secg/secp256k1", "1.3.132.0.15": "nist/B-163", "1.3.132.0.16": "nist/K-283",
	"1.3.132.0.17": "nist/B-283", "1.3.132.0.22": "secg/sect131r1", "1.3.132.0.23": "secg/sect131r2",
	"1.3.132.0.24": "secg/sect193r1", "1.3.132.0.25": "secg/sect193r2", "1.3.132.0.26": "nist/K-233",
	"1.3.132.0.27": "nist/B-233", "1.3.132.0.28": "secg/secp128r1", "1.3.132.0.29": "secg/secp128r2",
	"1.3.132.0.30": "secg/secp160r2", "1.3.132.0.31": "secg/secp192k1", "1.3.132.0.32": "secg/secp224k1",
	"1.3.132.0.33": "nist/P-224", "1.3.132.0.34": "nist/P-384", "1.3.132.0.35": "nist/P-521",
	"1.3.132.0.36": "nist/K-409", "1.3.132.0.37": "nist/B-409", "1.3.132.0.38": "nist/K-571", "1.3.132.0.39": "nist/B-571",

	"1.3.36.3.3.2.8.1.1.1": "brainpool/brainpoolP160r1", "1.3.36.3.3.2.8.1.1.2": "brainpool/brainpoolP160t1",
	"1.3.36.3.3.2.8.1.1.3": "brainpool/brainpoolP192r1", "1.3.36.3.3.2.8.1.1.4": "brainpool/brainpoolP192t1",
	"1.3.36.3.3.2.8.1.1.5": "brainpool/brainpoolP224r1", "1.3.36.3.3.2.8.1.1.6": "brainpool/brainpoolP224t1",
	"1.3.36.3.3.2.8.1.1.7": "brainpool/brainpoolP256r1", "1.3.36.3.3.2.8.1.1.8": "brainpool/brainpoolP256t1",
	"1.3.36.3.3.2.8.1.1.9": "brainpool/brainpoolP320r1", "1.3.36.3.3.2.8.1.1.10": "brainpool/brainpoolP320t1",
	"1.3.36.3.3.2.8.1.1.11": "brainpool/brainpoolP384r1", "1.3.36.3.3.2.8.1.1.12": "brainpool/brainpoolP384t1",
	"1.3.36.3.3.2.8.1.1.13": "brainpool/brainpoolP512r1", "1.3.36.3.3.2.8.1.1.14": "brainpool/brainpoolP512t1",

	"1.2.156.10197.1.301": "oscaa/SM2",
	"1.3.101.110":         "other/Curve25519", "1.3.101.111": "other/Curve448",
	"1.3.101.112": "other/Ed25519", "1.3.101.113": "other/Ed448",
}
