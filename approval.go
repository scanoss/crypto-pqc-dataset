// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// The approval gate. Assess approves an asset built from metadata only when
// its own fields, read closed-world, state one algorithm (or one hybrid) with
// at most one curve, one size and one parameter set, and those are the facts
// the asset carries. Every token of every own field must be a known spelling:
// an unknown token, a second algorithm, a curve or size that disagrees, or a
// number that is not a bare positive integer leaves the approval unverified.
// The gate never gives a verdict of its own; it only withholds approvals.

// gateNames are the own fields that name the algorithm, gateCurves the ones
// that must each be one curve's spelling, and gateSizes the ones that must
// each be a bare positive integer.
var (
	gateNames  = []string{"algorithmFamily", "materialAlgorithm", "algorithmName", "classicalAlgorithm"}
	gateCurves = []string{"ellipticCurve", "materialCurve", "curve"}
	gateSizes  = []string{"keyLength", "materialSize"}
)

// ikeCurves are the curves of the IKE group numbers that are ECDH aliases
// (RFC 5903, RFC 8031). Only the gate reads them: "DH19-P384" names two
// curves, but "DH19" alone gives the asset no curve it did not have before.
var ikeCurves = map[string]string{
	"DH19": "nist/P-256", "DH20": "nist/P-384", "DH21": "nist/P-521",
	"DH31": "other/Curve25519", "DH32": "other/Curve448",
}

// gateWith splits "SHA256withECDSA"; no spelling in the dataset holds "with".
var gateWith = regexp.MustCompile(`(?i)with`)

// gateTokens splits a value on every character that is not a letter or a
// digit, and on "with".
func gateTokens(s string) []string {
	var out []string
	for _, word := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		for _, t := range gateWith.Split(word, -1) {
			if t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// gateRun is the most tokens one spelling, plus a trailing number, spans.
var gateRun = sync.OnceValue(func() int {
	d := mustLoad()
	longest := 0
	measure := func(spellings []string) {
		for _, s := range spellings {
			longest = max(longest, len(gateTokens(s)))
		}
	}
	for i := range d.Families {
		measure(append([]string{d.Families[i].Name}, d.Families[i].Aliases...))
	}
	for _, c := range d.curves.rows {
		measure(c.spellings())
	}
	for _, g := range d.dhGroups.rows {
		measure(g.spellings())
	}
	return longest + 1
})

// gateFacts is everything the own fields state, before it is checked for
// agreement.
type gateFacts struct {
	families []Family
	curves   []string
	groups   []DHGroup
	// numbers are the parameters algorithm spellings carry ("RSA-4096",
	// "ML-KEM-1024") and the sizes keyLength and materialSize state.
	numbers []int
	// setIDs are the numbers in algorithmParameterSetIdentifier: the
	// parameter set of a post-quantum family, the hash size on "ECDSA-SHA384".
	setIDs []int
}

// approvalDoubt says why the asset's own fields do not state one consistent
// set of facts that is the asset's, or "" when they do.
//
//nolint:gocritic // Asset is passed by value everywhere else in the package.
func approvalDoubt(metadata map[string]string, a Asset) string {
	var g gateFacts
	for _, key := range gateNames {
		if doubt := g.readName(metadata[key]); doubt != "" {
			return fmt.Sprintf("%s: %s", key, doubt)
		}
	}
	for _, key := range gateCurves {
		if v := metadata[key]; v != "" {
			c, ok := wholeCurve(v)
			if !ok {
				return fmt.Sprintf("%s %q is not one curve", key, v)
			}
			g.curves = append(g.curves, c)
		}
	}
	for _, key := range gateSizes {
		if v := metadata[key]; v != "" {
			n, ok := bareInt(v)
			if !ok {
				return fmt.Sprintf("%s %q is not a bare positive integer", key, v)
			}
			g.numbers = append(g.numbers, n)
		}
	}
	if v := metadata["algorithmParameterSetIdentifier"]; v != "" {
		if n, ok := bareInt(v); ok {
			g.setIDs = append(g.setIDs, n)
		} else if c, ok := wholeCurve(v); ok {
			g.curves = append(g.curves, c)
		} else {
			return fmt.Sprintf("algorithmParameterSetIdentifier %q is neither a bare positive integer nor one curve", v)
		}
	}
	return g.check(a)
}

// readName consumes a name's tokens left to right, taking at each place the
// longest run that spells a family, a curve, a DH group or a cipher mode.
func (g *gateFacts) readName(v string) string {
	d := mustLoad()
	tokens := gateTokens(v)
	for i := 0; i < len(tokens); {
		j := min(len(tokens), i+gateRun())
		for ; j > i; j-- {
			if g.readRun(d, tokens[i:j]) {
				break
			}
		}
		if j == i {
			return fmt.Sprintf("token %q is no known spelling", tokens[i])
		}
		i = j
	}
	return ""
}

// spelled is what one run of words spells: a family and the number it
// carries, a curve, a DH group, or a cipher mode.
type spelled struct {
	family   Family
	param    int
	isFamily bool
	curve    int
	isCurve  bool
	group    int
	isGroup  bool
}

func spellingOf(d *dataset, run []string) (spelled, bool) {
	for _, t := range run {
		if !isASCII(t) {
			return spelled{}, false
		}
	}
	spelling := strings.Join(run, "-")
	token := normalize(spelling)
	var s spelled
	s.family, s.param, s.isFamily = Resolve(spelling)
	if n := strconv.Itoa(s.param); s.isFamily && s.param > 0 && strings.HasSuffix(strings.TrimSuffix(token, n), "0") {
		s.isFamily = false // "RSA-04096": the number is not written as one
	}
	s.curve, s.isCurve = d.curves.index[token]
	s.group, s.isGroup = d.dhGroups.index[token]
	if s.isCurve {
		s.param = 0 // the number in "ES384" names the curve
	}
	ok := s.isFamily || s.isCurve || s.isGroup || (len(run) == 1 && ignorableParts[token])
	return s, ok
}

func (g *gateFacts) readRun(d *dataset, run []string) bool {
	s, ok := spellingOf(d, run)
	if !ok {
		return false
	}
	switch {
	case s.isGroup:
		g.groups = append(g.groups, d.dhGroups.rows[s.group])
	case s.isFamily && s.family.PQCStatus != NotApplicable:
		g.families = append(g.families, s.family)
		if s.param > 0 {
			g.numbers = append(g.numbers, s.param)
		}
	}
	token := normalize(strings.Join(run, "-"))
	switch {
	case s.isCurve:
		g.curves = append(g.curves, d.curves.rows[s.curve].Name)
	case ikeCurves[token] != "":
		g.curves = append(g.curves, ikeCurves[token])
	case s.isFamily && len(run) > 1:
		g.readAlias(d, run, s.family)
	case s.isFamily && s.family.PQCStatus == Hybrid && s.family.Curve != "":
		g.curves = append(g.curves, s.family.Curve)
	}
	return true
}

// readAlias reads the curves and other algorithms an alias of several words
// spells, as nistp384 in "mlkem1024nistp384-sha384" or ECDSA in "RSA/ECDSA".
func (g *gateFacts) readAlias(d *dataset, run []string, f Family) {
	if f.PQCStatus == Hybrid {
		if f.Curve != "" {
			g.curves = append(g.curves, f.Curve)
		}
		return
	}
	plain, _, _ := d.curveRuns(run)
	for _, pc := range plain {
		g.curves = append(g.curves, pc.Name)
	}
	g.families = append(g.families, otherFamilies(run, f)...)
}

// otherFamilies lists the public-key families other than f that an alias
// of f is made of, when shorter spellings account for every word of it:
// "RSA/ECDSA" is an RSA alias that also names ECDSA, while "SLH-DSA" is no
// DSA, since "SLH" spells nothing.
func otherFamilies(run []string, f Family) []Family {
	var out []Family
	for i := 0; i < len(run); {
		j := min(len(run), i+gateRun())
		if i == 0 {
			j = min(j, len(run)-1)
		}
		for ; j > i; j-- {
			if sub, _, ok := Resolve(strings.Join(run[i:j], "-")); ok {
				if sub.Name != f.Name && sub.PQCStatus != NotApplicable {
					out = append(out, sub)
				}
				break
			}
		}
		if j == i {
			return nil
		}
		i = j
	}
	return out
}

// check reports whether the facts are one algorithm's, agree with each
// other, and are the facts the asset carries.
//
//nolint:gocritic // see approvalDoubt
func (g *gateFacts) check(a Asset) string {
	main, doubt := g.algorithm()
	if doubt != "" {
		return doubt
	}
	// An EC key is the less specific name of the elliptic-curve algorithm.
	if main.Name != a.Family.Name && (a.Family.Name != "EC" || main.PQCStatus == Hybrid || !mayHaveCurve(main)) {
		return fmt.Sprintf("the own fields name %s, the asset is %s", main.Name, a.Family.Name)
	}
	curve, ok := agreed(g.curves)
	if len(g.curves) > 0 && !ok {
		return fmt.Sprintf("the own fields state curves %v", distinct(g.curves))
	}
	if doubt := g.agreement(main, curve); doubt != "" {
		return doubt
	}
	return g.carried(&a, curve)
}

// carried checks that the asset's facts are the ones the own fields state.
func (g *gateFacts) carried(a *Asset, curve string) string {
	switch {
	case a.Curve.Name != curve:
		return fmt.Sprintf("the own fields state curve %q, the asset carries %q", curve, a.Curve.Name)
	case a.KeyBits > 0 && !slices.Contains(g.sizes(), a.KeyBits):
		return fmt.Sprintf("the asset's key size %d is not one the own fields state", a.KeyBits)
	case a.Parameter > 0 && !slices.Contains(g.numbers, a.Parameter) && !slices.Contains(g.setIDs, a.Parameter):
		return fmt.Sprintf("the asset's parameter %d is not one the own fields state", a.Parameter)
	case a.DHGroup.Name != "" && (len(g.groups) == 0 || g.groups[0].Name != a.DHGroup.Name):
		return fmt.Sprintf("the asset's group %s is not one the own fields state", a.DHGroup.Name)
	}
	return ""
}

// algorithm gives the one public-key algorithm the facts name. A bare curve
// or EC key beside an elliptic-curve algorithm states its curve, and a hybrid's
// own halves beside it ("ML-KEM", "ECDH" on SecP384r1MLKEM1024) are no second
// algorithm. A DH group names DH.
func (g *gateFacts) algorithm() (Family, string) {
	families := slices.Clone(g.families)
	if len(g.groups) > 0 {
		dh, _, _ := Resolve("DH")
		families = append(families, dh)
	}
	names := map[string]Family{}
	for _, f := range families {
		names[f.Name] = f
	}
	if _, ok := names["EC"]; ok && len(names) > 1 &&
		!slices.ContainsFunc(families, func(f Family) bool { return f.Name != "EC" && !mayHaveCurve(f) }) {
		delete(names, "EC")
	}
	for _, h := range names {
		if h.PQCStatus == Hybrid {
			dropHalves(names, h)
		}
	}
	if len(names) != 1 {
		return Family{}, fmt.Sprintf("the own fields name %d public-key algorithms", len(names))
	}
	for _, f := range names {
		return f, ""
	}
	return Family{}, ""
}

// dropHalves removes the families that are halves of hybrid h: the
// post-quantum family its name spells, and ECDH when h names its curve.
func dropHalves(names map[string]Family, h Family) {
	for name, f := range names {
		if (f.PQCStatus == Safe && strings.Contains(normalize(h.Name), normalize(f.Name))) || (name == "ECDH" && h.Curve != "") {
			delete(names, name)
		}
	}
}

// agreement checks the curve and the numbers against the algorithm: a
// finite-field key has one size and no curve, a post-quantum one one
// parameter set and no curve, an elliptic-curve key the size of its curve,
// and a hybrid only the parameter set its name carries.
func (g *gateFacts) agreement(main Family, curve string) string {
	switch {
	case len(g.groups) > 0 && main.Name != "DH":
		return fmt.Sprintf("a DH group beside %s", main.Name)
	case main.PQCStatus == Hybrid:
		return g.hybridAgreement(main, curve)
	case modulusFamilies[main.Name] || main.PQCStatus == Safe:
		if curve != "" {
			return fmt.Sprintf("curve %s beside %s", curve, main.Name)
		}
		if numbers := append(g.sizes(), g.setIDs...); len(numbers) > 0 {
			if _, ok := agreed(numbers); !ok {
				return fmt.Sprintf("the own fields state sizes %v", distinct(numbers))
			}
		}
		return ""
	case mayHaveCurve(main):
		return g.curveAgreement(main, curve)
	}
	return fmt.Sprintf("%s is no public-key algorithm", main.Name)
}

func (g *gateFacts) hybridAgreement(h Family, curve string) string {
	if curve != "" && curve != h.Curve {
		return fmt.Sprintf("curve %s beside %s", curve, h.Name)
	}
	name := normalize(h.Name)
	suffix := name[len(strings.TrimRight(name, "0123456789")):]
	for _, n := range append(slices.Clone(g.numbers), g.setIDs...) {
		if strconv.Itoa(n) != suffix {
			return fmt.Sprintf("%d is not the parameter set of %s", n, h.Name)
		}
	}
	return ""
}

func (g *gateFacts) curveAgreement(main Family, curve string) string {
	if len(g.numbers) == 0 {
		return ""
	}
	c, ok := ResolveCurve(curve)
	if !ok {
		return fmt.Sprintf("size %v beside %s with no curve", distinct(g.numbers), main.Name)
	}
	for _, n := range g.numbers {
		if n != c.Bits {
			return fmt.Sprintf("size %d beside %s, a %d-bit curve", n, c.Name, c.Bits)
		}
	}
	return ""
}

// sizes are the numbers and, on DH, the bits of the groups named.
func (g *gateFacts) sizes() []int {
	out := slices.Clone(g.numbers)
	for _, group := range g.groups {
		out = append(out, group.Bits)
	}
	return out
}

func wholeCurve(v string) (string, bool) {
	if !isASCII(v) {
		return "", false
	}
	d := mustLoad()
	i, ok := d.curves.index[normalize(v)]
	if !ok {
		return "", false
	}
	return d.curves.rows[i].Name, true
}

var bareIntPattern = regexp.MustCompile(`^[1-9]\d{0,8}$`)

func bareInt(v string) (int, bool) {
	if !bareIntPattern.MatchString(v) {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func distinct[T comparable](values []T) []T {
	var out []T
	for _, v := range values {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
