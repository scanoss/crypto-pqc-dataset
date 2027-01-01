// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"regexp"
	"slices"
	"strings"
)

// An asset's public facts are known only when every field agrees on them. A
// date needs more: which values the fields support when they disagree, and
// which of them belongs to which algorithm of a list. datesRead keeps that
// for NISTDeadline, beside the public facts and never instead of them.

// datesRead is what AssetFromMetadata read for NISTDeadline.
type datesRead struct {
	algorithms []datedAlgorithm
	// facts are the public facts read beside it: an asset whose caller changed
	// one is dated by its public fields.
	facts datedFacts
}

type datedFacts struct {
	family, curve, group string
	bits, parts          int
}

func factsNow(a *Asset) datedFacts {
	return datedFacts{a.Family.Name, a.Curve.Name, a.DHGroup.Name, a.KeyBits, len(a.Parts)}
}

// datedAlgorithm is one classical algorithm a field states, with every value
// the metadata supports for its facts.
type datedAlgorithm struct {
	family, field string
	// alone is set on the only entry of a field that is no cipher suite: a
	// label, which another field may refine ("ECDH" beside "X25519").
	alone, suite bool
	// certificate marks another asset's algorithm: no field states its facts.
	certificate bool
	// ecOnly is set on ECMQV, which has no finite-field group, and ffOnly on
	// FFDH and DHE, which have one whatever curve another word spells.
	ecOnly, ffOnly bool
	// curves may hold "", a curve field's spelling that names none.
	curves, groups []string
	// sizes are the size fields' and named the numbers in the name, which may
	// be a modulus: "RSA-2048".
	sizes, named []int
	schemes      []rsaScheme
}

// namedHybrid is a hybrid a field names, which has no date of its own.
type namedHybrid struct {
	family          Family
	field, spelling string
}

// rsaScheme tells apart the RSA scheme NIST dates on its own; empty is any other.
type rsaScheme string

const (
	// schemePKCS1Encryption is RSA PKCS #1 v1.5 encryption or key transport.
	schemePKCS1Encryption rsaScheme = "pkcs1-v1_5-encryption"
	// schemePKCS1 is PKCS #1 v1.5 with nothing to tell encryption from signatures.
	schemePKCS1 rsaScheme = "pkcs1-v1_5"
)

// curveFamilies are the families whose name is a curve or a set of curves,
// each with one of them: NIST dates none, so which one does not matter.
var curveFamilies = map[string]string{"secp256k1": "secg/secp256k1", "Brainpool": "brainpool/brainpoolP256r1", "SM2": "oscaa/SM2"}

const familyECDH = "ECDH"

// curveDated are the families NIST dates by curve.
var curveDated = map[string]bool{"EC": true, "ECDSA": true, familyECDH: true, "MQV": true, "EdDSA": true}

// namedModulus is the size above which a number in a name may be a modulus:
// up to it, it is a digest ("RSA-OAEP-256") or a version ("RSA1_5").
const namedModulus = 512

// readDates reads the metadata of an asset of family f; tls are the parts of
// a TLS finding, nil on any other.
func readDates(metadata map[string]string, f Family, tls []tlsPart) []datedAlgorithm {
	var algorithms []datedAlgorithm
	var hybrids []namedHybrid
	if tls != nil {
		algorithms, hybrids = tlsAlgorithms(tls)
	} else {
		algorithms, hybrids = fieldAlgorithms(metadata, f)
	}
	if f.PQCStatus == Hybrid && len(hybrids) == 0 {
		hybrids = append(hybrids, namedHybrid{family: f}) // a pair of fields
	}
	if len(algorithms) == 0 && len(hybrids) == 0 && f.PQCStatus == Vulnerable {
		algorithms = []datedAlgorithm{{family: f.Name, alone: true}}
	}
	algorithms = dropLabels(algorithms, hybrids)
	attachCurves(algorithms, hybrids, fieldCurves(metadata))
	attachSizes(algorithms, metadata, tls != nil)
	attachSchemes(algorithms, metadata)
	return algorithms
}

// fieldAlgorithms reads the asset's own names, and a certificate's signature
// algorithm when the family comes from there.
func fieldAlgorithms(metadata map[string]string, f Family) (out []datedAlgorithm, hybrids []namedHybrid) {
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
			found, hybrid := algorithmsOf(key, name, familiesNamed(name))
			out, hybrids = append(out, labels(found, len(names) == 1)...), append(hybrids, hybrid...)
		}
	}
	return out, hybrids
}

// tlsAlgorithms reads the entries of a TLS finding that are in use.
func tlsAlgorithms(parts []tlsPart) (out []datedAlgorithm, hybrids []namedHybrid) {
	entries := map[string]int{}
	for i := range parts {
		entries[parts[i].field]++
	}
	for i := range parts {
		p := &parts[i]
		suite := false
		names := []string{p.spelling}
		switch p.reading.(type) {
		case algorithmReading:
			names = algorithmsIn(p.spelling)
		case suiteReading:
			suite = true
		case unknownReading: // may be a curve no family has as an alias
		default:
			continue
		}
		for _, name := range names {
			families := familiesOf(p.reading)
			if len(names) > 1 {
				families = familiesNamed(name)
			}
			found, hybrid := algorithmsOf(p.field, name, families)
			for j := range found {
				found[j].suite = suite
			}
			alone := entries[p.field] == 1 && len(names) == 1 && !suite
			out, hybrids = append(out, labels(found, alone)...), append(hybrids, hybrid...)
		}
	}
	return out, hybrids
}

func labels(algorithms []datedAlgorithm, alone bool) []datedAlgorithm {
	for i := range algorithms {
		algorithms[i].alone = alone && len(algorithms) == 1
	}
	return algorithms
}

// familiesNamed lists the families one entry of a name spells.
func familiesNamed(name string) []Family {
	var out []Family
	if f, ok := familyOf(map[string]string{"algorithmName": name}); ok {
		if f.PQCStatus == Hybrid {
			return []Family{f}
		}
		out = append(out, f)
	}
	return append(out, familiesOf(algorithmReading{parts: partsOfName(name, false, mustClassical())})...)
}

// algorithmsOf gives the classical algorithms of one entry, each with the
// facts the entry spells, or the hybrid the entry is.
func algorithmsOf(field, name string, families []Family) ([]datedAlgorithm, []namedHybrid) {
	if h, ok := hybridOf(families); ok {
		return nil, []namedHybrid{{h, field, name}}
	}
	var classical []string
	for i := range families {
		if families[i].PQCStatus == Vulnerable {
			classical = append(classical, families[i].Name)
		}
	}
	curves := curvesSpelled(name)
	if len(families) == 0 && len(curves) > 0 {
		classical = []string{"EC"} // a curve no family has as an alias: "K-409"
	}
	// A curve or a group beside the algorithm that uses it is no second one.
	hasCurve := func(f string) bool { return f != "EC" && (curveDated[f] || curveFamilies[f] != "") }
	refined := slices.ContainsFunc(classical, hasCurve)
	mqv := slices.Contains(classical, "MQV")
	var out []datedAlgorithm
	for _, family := range distinct(classical) {
		if (family == "EC" && refined) || (family == "DH" && mqv) {
			continue
		}
		a := datedAlgorithm{family: family, field: field, certificate: isOtherAsset(field)}
		a.readName(name, curves)
		out = append(out, a)
	}
	return out, nil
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

// readName reads the facts the entry's own name, which spells curves, states.
func (a *datedAlgorithm) readName(name string, curves []string) {
	f, _, _ := Resolve(a.family)
	if c := curveFamilies[a.family]; c != "" {
		a.family, a.curves = "EC", []string{c}
	}
	if len(curves) > 0 && (f.Name == "DH" || !modulusFamilies[f.Name]) {
		a.curves = curves
	}
	if f.Name == "DH" || f.Name == "MQV" {
		d := mustLoad()
		for _, i := range d.dhGroups.all(name) {
			a.groups = append(a.groups, d.dhGroups.rows[i].Name)
		}
		token := normalize(name)
		a.ecOnly = strings.Contains(token, "ECMQV")
		a.ffOnly = strings.Contains(token, "FFDH") || strings.Contains(strings.ReplaceAll(token, "ECDHE", ""), "DHE")
	}
	if modulusFamilies[f.Name] && len(a.groups) == 0 {
		numbers, _ := parametersIn(name, f)
		for _, word := range splitName(name) {
			if n := positive(word); n%256 == 0 { // "RSA-PKCS1-1024"
				numbers = append(numbers, n)
			}
		}
		a.named = distinct(slices.DeleteFunc(numbers, func(n int) bool { return n <= namedModulus }))
	}
	if f.Name == familyRSA {
		a.schemes = schemesOf(name)
	}
}

func (a *datedAlgorithm) bare() bool {
	return len(a.curves) == 0 && len(a.groups) == 0 && len(a.named) == 0 && len(a.schemes) == 0
}

// dropLabels drops a label that another field refines: a name of the same
// family, or a hybrid the label is the classical half of. A classical
// algorithm listed beside a hybrid is a fallback, and stays.
func dropLabels(algorithms []datedAlgorithm, hybrids []namedHybrid) []datedAlgorithm {
	var out []datedAlgorithm
	for i := range algorithms {
		a := &algorithms[i]
		refines := func(b datedAlgorithm) bool {
			return b.field != a.field && !b.certificate && b.family == a.family
		}
		half := func(h namedHybrid) bool { return h.field != a.field && h.hasHalf(a) }
		if a.alone && !a.certificate &&
			((a.bare() && (slices.ContainsFunc(algorithms[i+1:], refines) || slices.ContainsFunc(out, refines))) ||
				slices.ContainsFunc(hybrids, half)) {
			continue
		}
		out = append(out, *a)
	}
	return out
}

// hasHalf reports whether a label can be the classical half of the hybrid.
func (h *namedHybrid) hasHalf(a *datedAlgorithm) bool {
	if len(a.groups) > 0 || (h.family.Curve != "" && slices.ContainsFunc(a.curves, func(c string) bool { return c != h.family.Curve })) {
		return false
	}
	signature := h.family.Name == "Composite-ML-DSA"
	var spelled []string
	halves := familiesOf(algorithmReading{parts: partsOfName(h.spelling, false, mustClassical())})
	for i := range halves {
		switch f := &halves[i]; {
		case f.PQCStatus == Vulnerable:
			spelled = append(spelled, f.Name)
		case f.PQCStatus == Safe && strings.HasSuffix(f.Name, "DSA"):
			signature = true
		}
	}
	switch a.family {
	case "EC":
		return true
	case "ECDSA", "EdDSA":
		return signature
	case familyECDH, "DH":
		return !signature
	}
	// Only a composite can have an RSA half, and its name may not say so.
	return slices.Contains(spelled, a.family) ||
		(len(spelled) == 0 && h.family.Curve == "" && h.family.Name != "X-Wing" && a.family == familyRSA)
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

// attachCurves gives each algorithm the curves of the curve fields when it
// spells none or when they contradict the curves the names spell. A label
// with no curve has the other fields' too.
func attachCurves(algorithms []datedAlgorithm, hybrids []namedHybrid, fields []string) {
	var spelled, groups []string
	for i := range algorithms {
		if !algorithms[i].certificate {
			spelled = append(spelled, algorithms[i].curves...)
			groups = append(groups, algorithms[i].groups...)
		}
	}
	known := slices.Clone(spelled)
	for i := range hybrids {
		known = append(known, hybrids[i].family.Curve)
	}
	other := slices.DeleteFunc(slices.Clone(fields), func(c string) bool { return c != "" && slices.Contains(known, c) })
	for i := range algorithms {
		a := &algorithms[i]
		if !a.takesFieldCurve() {
			continue
		}
		switch {
		case len(a.curves) > 0:
			a.curves = slices.Concat(a.curves, other)
		case a.alone && len(a.groups) == 0:
			a.curves = slices.Concat(fields, spelled)
			if a.family == "DH" || a.family == "MQV" {
				a.groups = slices.Clone(groups)
			}
		default:
			a.curves = slices.Clone(fields)
		}
		a.curves = distinct(a.curves)
	}
}

// takesFieldCurve reports whether the finding's curve fields can be about the
// algorithm. Beside a cipher suite they state the key exchange's curve, not
// the certificate's.
func (a *datedAlgorithm) takesFieldCurve() bool {
	return !a.certificate && (curveDated[a.family] || a.family == "DH") && (!a.suite || a.family == familyECDH)
}

// attachSizes gives each algorithm the sizes of the size fields. In a TLS
// finding a small one is the cipher's.
func attachSizes(algorithms []datedAlgorithm, metadata map[string]string, tls bool) {
	var sizes []int
	for _, key := range []string{"keyLength", "materialSize"} {
		if n := positive(metadata[key]); n > 0 && (!tls || n > namedModulus) {
			sizes = append(sizes, n)
		}
	}
	for i := range algorithms {
		if !algorithms[i].certificate {
			algorithms[i].sizes = distinct(sizes)
		}
	}
	addSizedCurves(algorithms)
}

// addSizedCurves adds the NIST curves of a size that none of the stated
// curves has: P-384 with a 256-bit key may be P-256.
func addSizedCurves(algorithms []datedAlgorithm) {
	d := mustLoad()
	var stated []int
	for i := range algorithms {
		for _, name := range algorithms[i].curves {
			c, _ := d.curves.lookup(name)
			stated = append(stated, c.Bits)
		}
	}
	for i := range algorithms {
		a := &algorithms[i]
		if len(a.curves) == 0 || !curveDated[a.family] {
			continue
		}
		for _, n := range a.sizes {
			if slices.Contains(stated, n) {
				continue
			}
			for j := range d.curves.rows {
				if c := &d.curves.rows[j]; c.Bits == n && strings.HasPrefix(c.Name, "nist/") {
					a.curves = append(a.curves, c.Name)
				}
			}
		}
	}
}

var (
	pkcs1Scheme = regexp.MustCompile(`(?i)pkcs[#_\-\s]*1(?:\D|$)|rsa1[_.\-]5`)
	otherScheme = regexp.MustCompile(`(?i)oaep|pss`)
	encryptUse  = regexp.MustCompile(`(?i)encrypt|decrypt|encaps|decaps|wrap|transport|encipher|decipher`)
	digestName  = regexp.MustCompile(`(?i)sha|md[245]|ripemd`)
	signUse     = regexp.MustCompile(`(?i)sign|verif`)
)

// schemesOf reads the scheme an RSA name spells, and the use when the name has
// it: PKCS #1 v1.5 takes a digest to sign and none to encrypt. It is nil when
// the name spells no scheme.
func schemesOf(name string) []rsaScheme {
	token := normalize(name)
	switch {
	case otherScheme.MatchString(name):
		return []rsaScheme{""}
	case !pkcs1Scheme.MatchString(name):
		return nil
	case strings.Contains(token, "RSASSA") || digestName.MatchString(name):
		return []rsaScheme{""}
	case strings.Contains(token, "RSAES") || strings.Contains(token, "RSA15"):
		return []rsaScheme{schemePKCS1Encryption}
	}
	return []rsaScheme{schemePKCS1}
}

// attachSchemes reads the padding field for the RSA names that spell no
// scheme, and the use of PKCS #1 v1.5 from the operation and the primitive.
func attachSchemes(algorithms []datedAlgorithm, metadata map[string]string) {
	padding := slices.Concat(schemesOf(metadata["algorithmPadding"]), schemesOf(metadata["padding"]))
	uses := pkcs1Uses(metadata)
	for i := range algorithms {
		a := &algorithms[i]
		if a.family != familyRSA || a.certificate {
			continue
		}
		if len(a.schemes) == 0 {
			a.schemes = padding
		}
		var schemes []rsaScheme
		for _, s := range a.schemes {
			if s == schemePKCS1 {
				schemes = append(schemes, uses...)
			} else {
				schemes = append(schemes, s)
			}
		}
		a.schemes = distinct(schemes)
	}
}

// pkcs1Uses gives what PKCS #1 v1.5 is in a finding: encryption, a signature
// (any other scheme to NIST's dates), both, or unknown. The primitive "pke"
// says nothing: producers write it on every RSA finding.
func pkcs1Uses(metadata map[string]string) []rsaScheme {
	operation := metadata["operation"]
	primitive := strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"]))
	var uses []rsaScheme
	if encryptUse.MatchString(operation) || primitive == "kem" || primitive == "key-wrap" {
		uses = append(uses, schemePKCS1Encryption)
	}
	if signUse.MatchString(operation) || primitive == "signature" {
		uses = append(uses, "")
	}
	if len(uses) == 0 {
		uses = append(uses, schemePKCS1)
	}
	return uses
}

// candidates lists the assets the algorithm can be, one per value its facts
// can have, and the fact that is missing when they do not share one schedule.
func (a *datedAlgorithm) candidates() (out []Asset, missing Fact) {
	f, _, _ := Resolve(a.family)
	out, missing = a.onCurves(f), FactCurve
	curves := len(out) > 0
	groupBits := make([]int, 0, len(a.groups))
	for _, name := range a.groups {
		g, _ := ResolveDHGroup(name)
		groupBits = append(groupBits, g.Bits)
		out = append(out, Asset{Family: f, DHGroup: g, KeyBits: g.Bits})
	}
	if !curves {
		missing = FactKeyBits
		if len(a.groups) > 0 {
			missing = FactDHGroup
		}
	}
	if !curves || a.ffOnly {
		for _, n := range slices.Concat(a.sizes, a.named) {
			if !slices.Contains(groupBits, n) && (!a.ecOnly || n <= namedModulus) {
				out = append(out, Asset{Family: f, KeyBits: n})
			}
		}
	}
	if len(out) == 0 || (a.ffOnly && len(a.groups)+len(a.sizes)+len(a.named) == 0) {
		out = append(out, Asset{Family: f})
	}
	return out, missing
}

// onCurves lists the algorithm on each curve it can be on.
func (a *datedAlgorithm) onCurves(f Family) []Asset {
	if f.Name == "DH" {
		f, _, _ = Resolve(familyECDH)
	}
	var out []Asset
	for _, name := range a.curves {
		if f.Kind == KindSignature && (name == "other/Curve25519" || name == "other/Curve448") {
			continue // they sign nothing, so they are another algorithm's
		}
		c, _ := mustLoad().curves.lookup(name)
		one := Asset{Family: f, Curve: c}
		if name == "" && len(a.sizes) == 1 {
			one.KeyBits = a.sizes[0]
		}
		out = append(out, one)
	}
	return out
}

// soonest dates one algorithm: the schedule all its candidates share, or the
// soonest of theirs, inferred.
func (p *profile) soonest(a *datedAlgorithm) (schedule, bool) {
	assets, missing := a.candidates()
	best, found, differ := p.soonestOf(assets)
	if found && differ {
		best.infer(missing)
	}
	if found && len(a.sizes) == 0 && len(a.named) > 0 {
		best.infer(FactKeyBits) // only the name gives the size
	}
	if len(a.schemes) == 0 {
		return best, found
	}
	var schemed []Asset
	for _, s := range a.schemes {
		for i := range assets {
			schemed = append(schemed, assets[i])
			schemed[len(schemed)-1].scheme = s
		}
	}
	s, ok, _ := p.soonestOf(schemed)
	switch {
	case !ok || s.Outcome != Disallowed || s.sameDates(&best):
		// The scheme changes no date, but an unknown use is still missing.
		if found && slices.Contains(s.Missing, FactOperation) {
			best.infer(FactOperation)
		}
		return best, found
	case len(a.schemes) > 1:
		s.infer(FactOperation)
	}
	return s, true
}

// soonestOf gives the soonest schedule of several assets; differ is set when
// they do not share one.
func (p *profile) soonestOf(assets []Asset) (best schedule, found, differ bool) {
	for i := range assets {
		s, ok := p.schedule(&assets[i])
		if !ok && curveDated[assets[i].Family.Name] {
			// NIST dates the curve for another use: an EC key's.
			key := assets[i]
			key.Family, _, _ = Resolve("EC")
			s, ok = p.schedule(&key)
		}
		differ = differ || (i > 0 && (ok != found || (ok && !s.sameDates(&best))))
		if ok && (!found || s.sooner(&best)) {
			best, found = s, true
		}
	}
	return best, found, differ
}

// infer marks a schedule as the earliest that could apply for want of a fact.
func (s *schedule) infer(missing Fact) {
	s.inferred = true
	if !slices.Contains(s.Missing, missing) {
		s.Missing = append(slices.Clone(s.Missing), missing)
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
