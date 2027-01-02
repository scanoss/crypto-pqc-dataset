// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// atom is one spelling a generated field is built from, with the facts it
// states written down by hand: the public-key algorithms it names, its
// curves, the sizes of a finite-field key and the parameter sets of a
// post-quantum one. junk marks a word no algorithm, curve or size explains.
type atom struct {
	text   string
	algs   []string
	curves []string
	sizes  []int
	params []int
	junk   bool
}

const (
	p256 = "nist/P-256"
	p384 = "nist/P-384"
	p521 = "nist/P-521"
	c255 = "other/Curve25519"
	c448 = "other/Curve448"
	e255 = "other/Ed25519"
)

// curveless are the finite-field and post-quantum algorithms: no curve, one
// size or parameter set.
var curveless = map[string]bool{"RSA": true, "DSA": true, "DH": true, "ML-KEM": true, "ML-DSA": true, "SLH-DSA": true, "LMS": true}

// realSets are the parameter sets FIPS 203 and FIPS 204 define.
var realSets = map[string][]int{"ML-KEM": {512, 768, 1024}, "ML-DSA": {44, 65, 87}}

// postQuantum are the post-quantum and hybrid algorithms the atoms name.
var postQuantum = map[string]bool{
	"ML-KEM": true, "ML-DSA": true, "SLH-DSA": true, "LMS": true,
	"SecP384r1MLKEM1024": true, "SecP256r1MLKEM768": true, "X25519MLKEM768": true, "X448MLKEM1024": true,
}

// ecUses are the algorithms an EC key beside them is the key of.
var ecUses = map[string]bool{"ECDSA": true, "ECDH": true}

// curveBits is the key size a size field beside each curve must state.
var curveBits = map[string]int{p256: 256, p384: 384, p521: 521, c255: 256, c448: 448, e255: 256}

// hybridFacts are the curve and ML-KEM parameter set of each hybrid.
var hybridFacts = map[string]struct {
	curve string
	param int
}{
	"SecP384r1MLKEM1024": {p384, 1024}, "SecP256r1MLKEM768": {p256, 768}, "X25519MLKEM768": {c255, 768},
}

var (
	familyAtoms = []atom{
		{text: "ECDSA", algs: []string{"ECDSA"}},
		{text: "ECDH", algs: []string{"ECDH"}},
		{text: "EC", algs: []string{"EC"}},
		{text: "RSA", algs: []string{"RSA"}},
		{text: "DH", algs: []string{"DH"}},
		{text: "DSA", algs: []string{"DSA"}},
		{text: "ML-KEM", algs: []string{"ML-KEM"}},
		{text: "ML-DSA", algs: []string{"ML-DSA"}},
		{text: "SLH-DSA", algs: []string{"SLH-DSA"}},
		{text: "LMS", algs: []string{"LMS"}},
		{text: "EdDSA", algs: []string{"EdDSA"}},
		{text: "Rabin", algs: []string{"Rabin"}},
		{text: "Paillier", algs: []string{"Paillier"}},
		{text: "SRP", algs: []string{"SRP"}},
		{text: "Dual_EC_DRBG", algs: []string{"Dual_EC_DRBG"}},
		{text: "SM9", algs: []string{"SM9"}},
		{text: "ECIES", algs: []string{"ECIES"}},
	}
	nameAtoms = append(slices.Clone(familyAtoms), []atom{
		{text: "ECDSA-P-384", algs: []string{"ECDSA"}, curves: []string{p384}},
		{text: "ECDSA-P-256", algs: []string{"ECDSA"}, curves: []string{p256}},
		{text: "ecdh-sha2-nistp384", algs: []string{"ECDH"}, curves: []string{p384}},
		{text: "ecdh-sha2-nistp256", algs: []string{"ECDH"}, curves: []string{p256}},
		{text: "ecdh-sha2-nistp521", algs: []string{"ECDH"}, curves: []string{p521}},
		{text: "ES384", algs: []string{"ECDSA"}, curves: []string{p384}},
		{text: "secp384r1", curves: []string{p384}},
		{text: "P-384", curves: []string{p384}},
		{text: "P-521", curves: []string{p521}},
		{text: "prime256v1", curves: []string{p256}},
		{text: "X25519", algs: []string{"ECDH"}, curves: []string{c255}},
		{text: "Ed25519", algs: []string{"EdDSA"}, curves: []string{e255}},
		{text: "DH19", algs: []string{"ECDH"}, curves: []string{p256}},
		{text: "DH20", algs: []string{"ECDH"}, curves: []string{p384}},
		{text: "DH31", algs: []string{"ECDH"}, curves: []string{c255}},
		{text: "DH32", algs: []string{"ECDH"}, curves: []string{c448}},
		{text: "RSA-4096", algs: []string{"RSA"}, sizes: []int{4096}},
		{text: "RSA-1024", algs: []string{"RSA"}, sizes: []int{1024}},
		{text: "ffdhe2048", algs: []string{"DH"}, sizes: []int{2048}},
		{text: "ffdhe4096", algs: []string{"DH"}, sizes: []int{4096}},
		{text: "DH16", algs: []string{"DH"}, sizes: []int{4096}},
		{text: "diffie-hellman-group1-sha1", algs: []string{"DH"}, sizes: []int{1024}},
		{text: "ML-KEM-1024", algs: []string{"ML-KEM"}, params: []int{1024}},
		{text: "ML-KEM-512", algs: []string{"ML-KEM"}, params: []int{512}},
		{text: "ML-DSA-87", algs: []string{"ML-DSA"}, params: []int{87}},
		{text: "ML-DSA-44", algs: []string{"ML-DSA"}, params: []int{44}},
		{text: "SecP384r1MLKEM1024", algs: []string{"SecP384r1MLKEM1024"}, curves: []string{p384}},
		{text: "mlkem1024nistp384-sha384", algs: []string{"SecP384r1MLKEM1024"}, curves: []string{p384}},
		{text: "SecP256r1MLKEM768", algs: []string{"SecP256r1MLKEM768"}, curves: []string{p256}},
		{text: "X25519MLKEM768", algs: []string{"X25519MLKEM768"}, curves: []string{c255}},
		{text: "X448MLKEM1024", algs: []string{"X448MLKEM1024"}, curves: []string{c448}},
		{text: "RSA/ECDSA", algs: []string{"RSA", "ECDSA"}},
		{text: "RSA/EC", algs: []string{"RSA", "EC"}},
		{text: "SHA384"},
		{text: "SHA-256"},
		{text: "AES-256-GCM"},
		// Hashes and ciphers that take a number, for the bare numbers below
		// to join: the number "SHA2-1024" holds is still a size.
		{text: "SHA2"},
		{text: "AES"},
		{text: "KMAC"},
		{text: "SHA3"},
		{text: "foo", junk: true},
		{text: "zz9", junk: true},
		{text: "v01", junk: true},
		{text: "ＲＳＡ", junk: true},
	}...)
	// numberAtoms are bare numbers: each states a size or parameter set,
	// whatever word it is written beside.
	numberAtoms = func() []atom {
		numbers := []int{256, 384, 521, 512, 768, 1024, 3072, 4096, 44, 87, 30, 72, 10, 25519}
		out := make([]atom, 0, len(numbers))
		for _, n := range numbers {
			out = append(out, atom{text: strconv.Itoa(n), sizes: []int{n}})
		}
		return out
	}()
	nameAndNumberAtoms = append(slices.Clone(nameAtoms), numberAtoms...)
	// hidden are characters no reader sees: combining marks, format
	// characters and controls. One inside a word leaves it unknown.
	hidden     = []string{"\u0300", "\u0301", "\u200b", "\u00ad", "\ufe0f", "\u2060", "\x00"}
	curveAtoms = []atom{
		{text: "P-384", curves: []string{p384}},
		{text: "nist/P-384", curves: []string{p384}},
		{text: "secp384r1", curves: []string{p384}},
		{text: "P-256", curves: []string{p256}},
		{text: "nist/P-521", curves: []string{p521}},
		{text: "X25519", curves: []string{c255}},
		{text: "P-256 P-384", curves: []string{p256, p384}},
		{text: "P-384|P-256", curves: []string{p384, p256}},
		{text: "ECDSA-P-384", algs: []string{"ECDSA"}, curves: []string{p384}, junk: true},
		{text: "SecP384r1MLKEM1024", junk: true},
		{text: "P-384\u00a0", junk: true},
		{text: "P-384x", junk: true},
	}
	canonicalSizes = []string{"256", "384", "521", "512", "768", "1024", "2048", "3072", "4096", "87", "44"}
	junkSizes      = []string{"1024 ", " 4096", "1024bits", "1,024", "0x400", "04096", "+3072", "3072.0", "4096\u00a0", "-1"}
	paramSetIDs    = []string{"384", "768", "1024", "87", "256", "512", "P-384", "prime256v1"}
	// Another asset's algorithm: a certificate's or a signature's. It never
	// states a fact about this one.
	otherValues = []string{"", "", "", "ECDSA-P-384", "ecdsa-sha2-nistp384", "ffdhe4096", "RSA-4096", "DH-ffdhe8192", "SecP384r1MLKEM1024", "ML-KEM-1024"}
	// separators are every printable ASCII punctuation character, the space,
	// and the Unicode spaces, dashes, commas and invisible characters a name
	// can carry.
	separators = append(strings.Split("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ", ""), "\u00a0", "\u2013", "\u2014", "\uff0c", "\u200b", "with", "WITH")
)

// sample is one generated finding: its metadata and every fact its own
// fields state.
type sample struct {
	metadata map[string]string
	atom
	// fieldSizes are keyLength and materialSize; setIDs the numbers in
	// algorithmParameterSetIdentifier.
	fieldSizes []int
	setIDs     []int
	// pqClassical is set when classicalAlgorithm names a post-quantum family
	// or a hybrid.
	pqClassical bool
}

func (s *sample) add(a atom) {
	s.algs = append(s.algs, a.algs...)
	s.curves = append(s.curves, a.curves...)
	s.sizes = append(s.sizes, a.sizes...)
	s.params = append(s.params, a.params...)
	s.junk = s.junk || a.junk
}

func pick[T any](r *sampler, pool []T) T { return pool[r.IntN(len(pool))] }

// words splits a spelling on everything but ASCII letters and digits.
func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
}

// glues reports whether words at the end of a and the start of b spell one
// family, curve or group together, as "EC" and "DSA" spell ECDSA: then the
// facts written down for a and b are not the facts of the joined name. Bare
// numbers may join a hash or a cipher ("SHA2-1024") or the family a names
// ("ML-KEM-768") as its parameter, since the number states the same fact
// either way; "SHA3-512" is a hash's own name, so 512 states nothing there.
func glues(a, b atom) bool {
	left, right := words(a.text), words(b.text)
	for i := range left {
		for j := 1; j <= len(right); j++ {
			spelling := strings.Join(append(slices.Clone(left[i:]), right[:j]...), "-")
			if f, param, ok := Resolve(spelling); ok {
				numbers := !slices.ContainsFunc(right[:j], func(w string) bool { return strings.Trim(w, "0123456789") != "" })
				if numbers && param > 0 && (f.PQCStatus == NotApplicable || slices.Contains(a.algs, f.Name)) {
					continue
				}
				return true
			}
			if _, ok := ResolveDHGroup(spelling); ok {
				return true
			}
			if c, ok := ResolveCurve(spelling); ok && slices.ContainsFunc(append(c.Aliases, c.Name), func(a string) bool { return normalize(a) == normalize(spelling) }) {
				return true
			}
		}
	}
	return false
}

// sampler draws samples from one random sequence. It remembers what glues
// answers: the samples ask it about the same few atoms many times.
type sampler struct {
	*rand.Rand
	glued map[gluedAtoms]bool
}

// gluedAtoms is everything glues reads: both texts and the algorithms of the first.
type gluedAtoms struct{ left, algs, right string }

func (r *sampler) glues(a, b atom) bool {
	key := gluedAtoms{a.text, strings.Join(a.algs, "\x00"), b.text}
	g, seen := r.glued[key]
	if !seen {
		g = glues(a, b)
		r.glued[key] = g
	}
	return g
}

// spell joins one to three atoms with random separators, and sometimes
// swaps the dashes inside an atom for one. Atoms that would glue into
// another spelling are not put side by side.
func spell(r *sampler, s *sample, pool []atom) string {
	var b strings.Builder
	var previous atom
	for i := range 1 + r.IntN(3)*r.IntN(2) {
		a := pick(r, pool)
		for i > 0 && r.glues(previous, a) {
			a = pick(r, pool)
		}
		previous = a
		s.add(a)
		text := a.text
		if r.IntN(4) == 0 {
			text = strings.ReplaceAll(text, "-", pick(r, separators))
		}
		if runes := []rune(text); r.IntN(10) == 0 && len(runes) > 1 {
			at := 1 + r.IntN(len(runes)-1)
			text = string(runes[:at]) + pick(r, hidden) + string(runes[at:])
			s.junk = true
		}
		if i > 0 {
			b.WriteString(pick(r, separators))
		}
		b.WriteString(text)
	}
	return b.String()
}

func randomSample(r *sampler) sample {
	s := sample{metadata: map[string]string{}}
	field := func(key string, pool []atom, odds int) {
		if r.IntN(odds) == 0 {
			s.metadata[key] = spell(r, &s, pool)
		}
	}
	field("algorithmFamily", familyAtoms, 2)
	field("materialAlgorithm", nameAndNumberAtoms, 3)
	s.metadata["algorithmName"] = spell(r, &s, nameAndNumberAtoms)
	if r.IntN(8) == 0 {
		before := len(s.algs)
		s.metadata["classicalAlgorithm"] = spell(r, &s, nameAndNumberAtoms)
		s.pqClassical = slices.ContainsFunc(s.algs[before:], func(a string) bool { return postQuantum[a] })
	}
	for _, key := range []string{"ellipticCurve", "materialCurve", "curve"} {
		field(key, curveAtoms, 3)
	}
	for _, key := range []string{"keyLength", "materialSize"} {
		switch r.IntN(6) {
		case 0, 1:
			v := pick(r, canonicalSizes)
			s.metadata[key] = v
			n, _ := strconv.Atoi(v)
			s.fieldSizes = append(s.fieldSizes, n)
		case 2:
			s.metadata[key] = pick(r, junkSizes)
			s.junk = true
		}
	}
	if r.IntN(3) == 0 {
		v := pick(r, paramSetIDs)
		s.metadata["algorithmParameterSetIdentifier"] = v
		if n, err := strconv.Atoi(v); err == nil {
			s.setIDs = append(s.setIDs, n)
		} else {
			s.curves = append(s.curves, map[string]string{"P-384": p384, "prime256v1": p256}[v])
		}
	}
	for _, key := range []string{"certificateAlgorithm", "signatureAlgorithm"} {
		if v := pick(r, otherValues); v != "" {
			s.metadata[key] = v
		}
	}
	return s
}

// single reports whether values hold exactly one value, however often.
func single[T comparable](values []T) bool {
	return len(values) > 0 && !slices.ContainsFunc(values, func(v T) bool { return v != values[0] })
}

// oneFactSet says why the sample's own fields do not state one algorithm
// with one consistent set of facts, or "" when they do. A bare curve names
// an EC key, an EC key beside ECDSA, ECDH or a hybrid is that algorithm's key,
// and a hybrid's halves beside it are the hybrid. A post-quantum family
// beside a hybrid in classicalAlgorithm is no classical half.
func oneFactSet(s *sample) string {
	if s.junk {
		return "a word no algorithm, curve or size explains"
	}
	if s.pqClassical {
		return "classicalAlgorithm names a post-quantum algorithm"
	}
	algs := map[string]bool{}
	for _, a := range s.algs {
		algs[a] = true
	}
	if len(algs) == 0 && len(s.curves) > 0 {
		algs["EC"] = true
	}
	for h := range hybridFacts {
		if algs[h] {
			delete(algs, "ML-KEM")
			delete(algs, "ECDH")
		}
	}
	for a := range algs {
		if ecUses[a] || hybridFacts[a].param > 0 {
			delete(algs, "EC")
		}
	}
	if len(algs) != 1 {
		return fmt.Sprintf("names %d algorithms", len(algs))
	}
	if len(s.curves) > 0 && !single(s.curves) {
		return fmt.Sprintf("states curves %v", s.curves)
	}
	var alg string
	for a := range algs {
		alg = a
	}
	numbers := append(slices.Clone(s.sizes), s.fieldSizes...)
	switch {
	case hybridFacts[alg].param > 0:
		h := hybridFacts[alg]
		if len(s.curves) > 0 && s.curves[0] != h.curve {
			return "a curve that is not the hybrid's"
		}
		for _, n := range append(append(append(slices.Clone(s.params), s.setIDs...), s.fieldSizes...), s.sizes...) {
			if n != h.param {
				return fmt.Sprintf("%d beside %s", n, alg)
			}
		}
	case curveless[alg]:
		if len(s.curves) > 0 {
			return "a curve beside " + alg
		}
		all := append(append(numbers, s.params...), s.setIDs...)
		if len(all) > 0 && !single(all) {
			return fmt.Sprintf("states sizes %v", all)
		}
		if sets, ok := realSets[alg]; ok && len(all) > 0 && !slices.Contains(sets, all[0]) {
			return fmt.Sprintf("%d is no %s parameter set", all[0], alg)
		}
	default:
		for _, n := range numbers {
			if len(s.curves) == 0 || curveBits[s.curves[0]] != n {
				return fmt.Sprintf("size %d beside curves %v", n, s.curves)
			}
		}
	}
	return ""
}

// needs lists the facts some rule of the profile that names the family
// decides by.
func needs(p *profile, f Family) (curve, bits, param bool) {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.namesFamily(f) {
			curve = curve || len(r.Curves) > 0
			bits = bits || r.MinKeyBits > 0
			param = param || len(r.Parameters) > 0
		}
	}
	return curve, bits, param
}

// No profile approves an asset unless its own fields, every word of every
// one, state one algorithm with one consistent set of facts, and those facts
// include each one the profile's rules decide by. Metadata is generated from
// atoms joined by any punctuation or Unicode separator: second algorithms,
// unknown words, curves and sizes that contradict, sizes that are no bare
// integer, and a certificate's or a signature's algorithm.
func TestNoApprovalWithoutOneOwnFact(t *testing.T) {
	t.Parallel()
	const samples, batches = 90000, 20
	// One sequence makes every sample, in order, whatever the number of batches: only the checks
	// run in parallel.
	r := &sampler{rand.New(rand.NewPCG(4956, 2026)), map[gluedAtoms]bool{}}
	all := make([]sample, samples)
	for i := range all {
		all[i] = randomSample(r)
	}
	var checked, approved [batches]int
	var unbacked [batches][]string
	t.Run("batches", func(t *testing.T) { // returns when every parallel batch has finished
		for i := range batches {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				batch := all[i*samples/batches : (i+1)*samples/batches]
				approved[i], unbacked[i] = unbackedApprovals(batch)
				checked[i] = len(batch)
			})
		}
	})
	total, approvals, failures := 0, 0, slices.Concat(unbacked[:]...)
	for i, n := range approved {
		total += checked[i]
		approvals += n
	}
	if total != samples {
		t.Errorf("checked %d samples; want %d", total, samples)
	}
	if approvals < 500 {
		t.Fatalf("only %d approvals in %d samples, so the property says little", approvals, samples)
	}
	for _, f := range failures[:min(len(failures), 25)] {
		t.Error(f)
	}
	if len(failures) > 0 {
		t.Errorf("%d approvals of %d are not backed by one consistent fact set (%d samples)", len(failures), approvals, samples)
	}
}

// unbackedApprovals counts the approvals the profiles give the samples, and
// describes each one the sample's own fields do not back.
func unbackedApprovals(samples []sample) (approvals int, failures []string) {
	ps := mustProfiles()
	for i := range samples {
		s := &samples[i]
		a, ok := AssetFromMetadata(s.metadata)
		if !ok {
			continue
		}
		for _, v := range Assess(a) {
			if v.Outcome != Approved {
				continue
			}
			approvals++
			p := &ps[slices.IndexFunc(ps, func(p profile) bool { return p.ID == v.Profile })]
			problem := oneFactSet(s)
			needCurve, needBits, needParam := needs(p, a.Family)
			switch {
			case problem != "":
			case needCurve && len(s.curves) == 0:
				problem = "no curve"
			case needBits && len(s.sizes)+len(s.fieldSizes) == 0:
				problem = "no key size"
			case needParam && len(s.params)+len(s.setIDs) == 0:
				problem = "no parameter set"
			}
			if problem != "" {
				failures = append(failures, fmt.Sprintf("%q: %s approves %s; own fields: %s", s.metadata, v.Profile, a.Family.Name, problem))
			}
		}
	}
	return approvals, failures
}

// Each shape verify round 7 found approved, and its neighbors. A name with
// several algorithms gets the least favorable verdict of any of them, and a
// profile approves it only when it approves each one.
func TestAssessOwnFactsAndParts(t *testing.T) {
	const otherCurves = "other than P-384 or P-521"
	const notApproved = "not approved in CNSA 2.0 or CNSA 1.0"
	checkProfile(t, "nsa-pp-26-4956", []profileCase{
		// A certificate's or a signature's curve is another asset's.
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768", "certificateAlgorithm", "ECDSA-P-384"), Disallowed, notApproved},
		{md("algorithmFamily", "ECDH", "algorithmName", "mlkem768x25519-sha256", "signatureAlgorithm", "ecdsa-sha2-nistp384"), Disallowed, notApproved},
		{md("algorithmName", "ECDH", "certificateAlgorithm", "ECDSA-P-384"), Unverified, otherCurves},
		{md("algorithmName", "ECDHE-RSA-AES256-GCM-SHA384", "signatureAlgorithm", "ECDSA-P-384"), Unverified, otherCurves},
		{md("algorithmName", "ECDSA-P-256-P-384", "certificateAlgorithm", "ECDSA-P-384"), Unverified, otherCurves},
		// Fields that state different curves, or a field no curve is read from.
		{md("algorithmName", "ECDSA", "ellipticCurve", "P-256-P-384", "materialCurve", "P-384"), Unverified, otherCurves},
		{md("algorithmName", "X25519", "ellipticCurve", "nist/P-384"), Unverified, otherCurves},
		{md("algorithmName", "ECDSA", "ellipticCurve", "nist/P-384", "materialCurve", "nist/P-256"), Unverified, otherCurves},
		{md("algorithmName", "ECDH", "materialCurve", "ECDSA-P-384"), Unverified, otherCurves},
		{md("algorithmName", "ECDSA", "ellipticCurve", "SecP384r1MLKEM1024"), Unverified, otherCurves},
		{md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA", "materialAlgorithm", "SecP384r1MLKEM1024"), Unverified, otherCurves},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384", "materialCurve", "secp384r1"), Approved, otherCurves},
		{md("algorithmName", "SecP384r1MLKEM1024", "ellipticCurve", "P-256"), Unverified, "RFC 10024"},
		// A DH group sizes a DH key only.
		{md("algorithmName", "RSA-ffdhe4096"), Unverified, "Table II (CNSA 1.0): RSA"},
		{md("algorithmName", "RSA-DH16"), Unverified, "Table II (CNSA 1.0): RSA"},
		{md("algorithmName", "RSA", "certificateAlgorithm", "ffdhe4096"), Unverified, "Table II (CNSA 1.0): RSA"},
		{md("algorithmName", "ffdhe2048-ffdhe4096"), Unverified, "Diffie-Hellman, minimum 3072-bit"},
		{md("algorithmFamily", "DH", "algorithmName", "ffdhe4096", "keyLength", "2048"), Unverified, "Diffie-Hellman, minimum 3072-bit"},
		{md("algorithmFamily", "RSA", "keyLength", "4096", "materialSize", "2048"), Unverified, "Table II (CNSA 1.0): RSA"},
		{md("algorithmName", "RSA-2048", "keyLength", "4096"), Unverified, "Table II (CNSA 1.0): RSA"},
		{md("algorithmName", "RSA-4096", "keyLength", "4096"), Approved, "Table II (CNSA 1.0): RSA"},
		// Lists and compounds: the least favorable part decides.
		{md("algorithmName", "ecdh-sha2-nistp384,mlkem768x25519-sha256"), Disallowed, notApproved},
		{md("algorithmName", "ECDSA-P521-X25519MLKEM768"), Disallowed, notApproved},
		{md("algorithmName", "ecdh-sha2-nistp384,ecdh-sha2-nistp256"), Disallowed, otherCurves},
		// Words no spelling accounts for leave the approval unverified.
		{md("algorithmName", "ecdh-sha2-nistp384,ext-info-c"), Unverified, otherCurves},
		{md("algorithmName", "ML-KEM-1024", "materialAlgorithm", "ML-DSA-87"), Unverified, "ML-DSA-87"},
	})
	checkProfile(t, "cnsa-1.0", []profileCase{
		{md("algorithmName", "ecdh-sha2-nistp384,mlkem768x25519-sha256"), Unverified, "use Curve P-384"},
		// CNSA 1.0 does not judge ML-KEM, so it cannot approve the list.
		{md("algorithmName", "ecdh-sha2-nistp384,mlkem1024"), "", ""},
	})
}

// Every input verify round 8 found approved: two algorithms glued by any
// separator, a DH group beside an elliptic-curve key, compounds of two
// algorithms, an IKE group whose curve is not the spelled one, sizes that
// contradict the curve or parameter set or are no bare integer, and a TLS
// suite whose authentication is RSA.
func TestNoApprovalForRound8Shapes(t *testing.T) {
	cases := make([]map[string]string, 0, 90)
	for _, sep := range []string{"|", "&", "!", "*", "=", " ", ";", "\u00a0", "\u2013", "\u2014", "\uff0c", "\u200b"} {
		cases = append(cases,
			md("algorithmName", "ecdh-sha2-nistp256"+sep+"ecdh-sha2-nistp384"),
			md("algorithmFamily", "ECDH", "algorithmName", "ecdh-sha2-nistp256"+sep+"ecdh-sha2-nistp384"),
			md("algorithmName", "ECDSA-P-256"+sep+"ECDSA-P-384"),
			md("algorithmName", "ecdh-sha2-nistp384"+sep+"diffie-hellman-group1-sha1"),
			md("algorithmName", "ECDSA-P-384"+sep+"X448MLKEM1024"),
		)
	}
	cases = append(cases,
		md("algorithmName", "DH19-P384"),
		md("algorithmName", "DH31-P384"),
		md("algorithmFamily", "ECDH", "algorithmName", "ECDH-P-384", "materialAlgorithm", "ffdhe2048"),
		md("algorithmFamily", "ECDH", "algorithmName", "ECDH-P-384", "materialAlgorithm", "diffie-hellman-group1-sha1"),
		md("algorithmName", "ECDSA-P-384-RSA-1024"),
		md("algorithmName", "ECDSA-P-384-DSA"),
		md("algorithmName", "ECDSA-P-384/DSA"),
		md("algorithmName", "ECDH-P-384-DH-1024"),
		md("algorithmName", "ecdh-sha2-nistp384-diffie-hellman-group1-sha1"),
		md("algorithmName", "ML-DSA-87-SLH-DSA"),
		md("algorithmName", "ML-DSA-87+SLH-DSA"),
		md("algorithmName", "RSA/ECDSA", "keyLength", "4096"),
		md("algorithmFamily", "ECDSA", "ellipticCurve", "nist/P-384", "keyLength", "256"),
		md("algorithmFamily", "ML-KEM", "algorithmName", "ML-KEM-1024", "keyLength", "512"),
		md("algorithmName", "SecP384r1MLKEM1024", "keyLength", "256"),
		md("algorithmFamily", "RSA", "keyLength", "1024 ", "materialSize", "4096"),
		md("algorithmFamily", "RSA", "keyLength", "1,024", "materialSize", "4096"),
		md("algorithmFamily", "RSA", "keyLength", "0x400", "materialSize", "4096"),
		md("algorithmFamily", "DH", "algorithmName", "ffdhe4096", "keyLength", "1024bits"),
		md("algorithmName", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ellipticCurve", "secp384r1"),
		md("algorithmName", "DH16-P-256"),
		md("algorithmName", "ML-KEM-1024", "algorithmParameterSetIdentifier", "512"),
		md("algorithmName", "ECDSA", "ellipticCurve", "P-384", "algorithmParameterSetIdentifier", "P-256"),
	)
	for _, m := range cases {
		a, ok := AssetFromMetadata(m)
		if !ok {
			continue
		}
		for _, v := range Assess(a) {
			if v.Outcome == Approved {
				t.Errorf("%q: %s approves %s", m, v.Profile, a.Family.Name)
			}
		}
	}
}

// The gate withholds an approval but keeps the verdict: unverified, naming
// the identity, with the clause that would have approved.
func TestGateGivesUnverifiedIdentity(t *testing.T) {
	a, _ := AssetFromMetadata(md("algorithmName", "ECDSA-P-384|ECDSA-P-384", "keyLength", "256"))
	for _, v := range Assess(a) {
		if v.Profile == "cnsa-1.0" && (v.Outcome != Unverified || !slices.Equal(v.Missing, []Fact{FactIdentity}) || !strings.Contains(v.Clause, "P-384")) {
			t.Errorf("cnsa-1.0 = %+v; want unverified, missing identity, the P-384 clause", v)
		}
	}
	a, _ = AssetFromMetadata(md("algorithmName", "ECDSA-P-384|ECDSA-P-384", "keyLength", "384"))
	if v := Assess(a); !slices.ContainsFunc(v, func(v Verdict) bool { return v.Profile == "cnsa-1.0" && v.Outcome == Approved }) {
		t.Errorf("a repeated name and the curve's own size: %+v; want cnsa-1.0 approved", v)
	}
}

// Every input verify round 9 found approved: a family beside EC that is no
// use of an EC key, a number a hash or cipher word carried, numbers read
// together from different words or no real parameter set, hidden characters
// inside a word, and a post-quantum name in classicalAlgorithm.
func TestNoApprovalForRound9Shapes(t *testing.T) {
	cases := make([]map[string]string, 0, 90)
	for _, other := range []string{"Rabin", "Paillier", "SRP", "Dual_EC_DRBG", "EdDSA", "ECIES", "SM9", "Pairing", "zkSNARK", "KZG"} {
		cases = append(cases,
			md("algorithmFamily", "EC", "algorithmName", "secp384r1-"+other),
			md("algorithmName", "EC-"+other, "ellipticCurve", "P-384"),
			md("algorithmFamily", "EC", "classicalAlgorithm", other, "ellipticCurve", "P-384"),
			md("algorithmFamily", "EC", "algorithmName", other, "ellipticCurve", "P-384"),
		)
	}
	for _, hidden := range []string{"\u0300", "\u200b", "\u00ad", "\ufe0f", "\x00"} {
		cases = append(cases,
			md("algorithmName", "RSA"+hidden+"3072", "keyLength", "3072"),
			md("algorithmName", "ML-KEM-1024"+hidden),
			md("algorithmName", "secp384r1"+hidden),
			md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384"+hidden),
		)
	}
	cases = append(cases,
		md("algorithmName", "ML-KEM-AES-768", "algorithmParameterSetIdentifier", "1024"),
		md("algorithmName", "ML-KEM-SHA2-512", "algorithmParameterSetIdentifier", "1024"),
		md("algorithmName", "ML-DSA-SHA3-44", "algorithmParameterSetIdentifier", "87"),
		md("algorithmName", "ML-DSA-AES-65", "algorithmParameterSetIdentifier", "87"),
		md("algorithmName", "RSA-SHA256-1024", "keyLength", "3072"),
		md("algorithmName", "RSA-AES-1024", "keyLength", "3072"),
		md("algorithmName", "DH-SHA2-1024", "keyLength", "3072"),
		md("algorithmName", "ffdhe3072-AES-2048"),
		md("algorithmName", "ECDSA-KMAC-521", "ellipticCurve", "P-384"),
		md("algorithmName", "ECDH-SHA2-25519", "ellipticCurve", "P-384"),
		md("algorithmName", "ECDH-AES-448", "materialCurve", "P-384"),
		md("algorithmName", "SecP384r1MLKEM1024", "classicalAlgorithm", "ECDH-AES-521"),
		md("algorithmName", "ML-KEM-512-1024"),
		md("algorithmName", "ML-KEM-1-0-2-4"),
		md("algorithmName", "ML-KEM-10241"),
		md("algorithmName", "ML-DSA-8-7"),
		md("algorithmName", "ML-DSA-87-87"),
		md("algorithmName", "RSA-30-72", "keyLength", "3072"),
		md("algorithmName", "ECDSA-P-3-84"),
		md("algorithmName", "ffdhe-30-72"),
		md("algorithmName", "ML-DSA", "algorithmParameterSetIdentifier", "256"),
		md("algorithmName", "ML-KEM", "materialSize", "384"),
		md("algorithmName", "SecP384r1MLKEM1024", "classicalAlgorithm", "ML-KEM-1024"),
		md("algorithmName", "SecP384r1MLKEM1024", "classicalAlgorithm", "Kyber"),
		md("algorithmName", "SecP256r1MLKEM768", "classicalAlgorithm", "SecP256r1MLKEM768"),
	)
	for _, m := range cases {
		a, ok := AssetFromMetadata(m)
		if !ok {
			continue
		}
		for _, v := range Assess(a) {
			if v.Outcome == Approved {
				t.Errorf("%q: %s approves %s", m, v.Profile, a.Family.Name)
			}
		}
	}
}

// Names whose every word is a known spelling, with a number only where it
// is the family's own, keep their approvals.
func TestRealNamesKeepApprovals(t *testing.T) {
	for _, m := range []map[string]string{
		md("algorithmName", "ecdsa-with-SHA384", "ellipticCurve", "P-384"),
		md("algorithmName", "SHA384withECDSA", "ellipticCurve", "P-384"),
		md("algorithmName", "ECDSA-SHA3-256", "ellipticCurve", "P-384"),
		md("algorithmName", "RSA-SHA256", "keyLength", "3072"),
		md("algorithmName", "ecdh-sha2-nistp384"),
		md("algorithmName", "ML-KEM-1024"),
		md("algorithmName", "ML-DSA-87", "algorithmParameterSetIdentifier", "87"),
		md("algorithmName", "SecP384r1MLKEM1024", "classicalAlgorithm", "ECDH-P-384"),
		md("algorithmFamily", "EC", "algorithmName", "ECDSA", "ellipticCurve", "P-384"),
		md("algorithmFamily", "EC", "algorithmName", "ECMQV", "ellipticCurve", "P-384"),
		md("algorithmName", "diffie-hellman-group16-sha512"),
	} {
		a, _ := AssetFromMetadata(m)
		if !slices.ContainsFunc(Assess(a), func(v Verdict) bool { return v.Outcome == Approved }) {
			t.Errorf("%q: no profile approves it; doubt %q", m, a.doubt)
		}
	}
}

// The algorithms an EC key may be named beside are the families profiles
// approve by curve, so a new curve approval for another family is a deliberate
// change to the gate. The gate only withholds approvals: a rule that never
// approves, such as the Ed25519 dates, does not concern it.
func TestECKeyAlgorithmsAreTheCurveApprovedFamilies(t *testing.T) {
	judged := map[string]bool{}
	for _, p := range mustProfiles() {
		for _, r := range p.Rules {
			for _, name := range r.Families {
				if f, _, _ := Resolve(name); r.Outcome == Approved && len(r.Curves) > 0 && name != "EC" && f.PQCStatus != Hybrid {
					judged[name] = true
				}
			}
		}
	}
	if !maps.Equal(judged, ecKeyAlgorithms) {
		t.Errorf("families approved by curve %v, ecKeyAlgorithms %v", judged, ecKeyAlgorithms)
	}
}

// The gate compares what it reads with what AssetFromMetadata carried: an
// asset whose curve, size, parameter or group the own fields do not state is
// not approved, whichever reader is wrong.
func TestGateRejectsCarriedFactsItDidNotRead(t *testing.T) {
	p256, _ := ResolveCurve("P-256")
	p384, _ := ResolveCurve("P-384")
	ffdhe2048, _ := ResolveDHGroup("ffdhe2048")
	for _, tc := range []struct {
		metadata map[string]string
		change   func(*Asset)
	}{
		{md("algorithmName", "ECDSA-P-384"), func(a *Asset) { a.Curve = p256 }},
		{md("algorithmName", "ECDSA"), func(a *Asset) { a.Curve = p384 }},
		{md("algorithmName", "RSA", "keyLength", "4096"), func(a *Asset) { a.KeyBits = 3072 }},
		{md("algorithmName", "ML-KEM-768"), func(a *Asset) { a.Parameter = 1024 }},
		{md("algorithmName", "ffdhe4096"), func(a *Asset) { a.DHGroup = ffdhe2048 }},
	} {
		a, _ := AssetFromMetadata(tc.metadata)
		if doubt := approvalDoubt(tc.metadata, a); doubt != "" {
			t.Fatalf("%q: %s", tc.metadata, doubt)
		}
		tc.change(&a)
		if approvalDoubt(tc.metadata, a) == "" {
			t.Errorf("%q: the gate accepts %+v", tc.metadata, a)
		}
	}
}
