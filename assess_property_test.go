// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// fieldValue is a metadata value and the facts it states about the asset
// that carries it, written down by hand. unreadable marks a value that states
// a curve no one can trust, such as a hybrid group in a curve field.
type fieldValue struct {
	value      string
	curves     []string
	dhBits     []int
	params     []int
	unreadable bool
}

const (
	p256 = "nist/P-256"
	p384 = "nist/P-384"
	p521 = "nist/P-521"
	c255 = "other/Curve25519"
)

var (
	familyValues = []fieldValue{
		{}, {value: "ECDSA"}, {value: "ECDH"}, {value: "EC"}, {value: "RSA"}, {value: "DH"}, {value: "ML-KEM"}, {value: "ML-DSA"},
	}
	nameValues = []fieldValue{
		{},
		{value: "ECDSA"},
		{value: "ECDH"},
		{value: "RSA"},
		{value: "DH"},
		{value: "ML-KEM"},
		{value: "ECDSA-P-384", curves: []string{p384}},
		{value: "ECDSA-P-256", curves: []string{p256}},
		{value: "secp384r1", curves: []string{p384}},
		{value: "P-384", curves: []string{p384}},
		{value: "ES384", curves: []string{p384}},
		{value: "ecdh-sha2-nistp384", curves: []string{p384}},
		{value: "ecdh-sha2-nistp521", curves: []string{p521}},
		{value: "X25519", curves: []string{c255}},
		{value: "ECDSA-P-256-P-384", curves: []string{p256, p384}},
		{value: "ECDSA-P521-X25519MLKEM768", curves: []string{p521, c255}},
		{value: "ecdh-sha2-nistp384,mlkem768x25519-sha256", curves: []string{p384, c255}},
		{value: "ecdh-sha2-nistp384,ecdh-sha2-nistp256", curves: []string{p384, p256}},
		{value: "ecdh-sha2-nistp384,ecdh-sha2-nistp521", curves: []string{p384, p521}},
		{value: "X25519MLKEM768", curves: []string{c255}},
		{value: "SecP384r1MLKEM1024", curves: []string{p384}},
		{value: "mlkem1024nistp384-sha384", curves: []string{p384}},
		{value: "SecP256r1MLKEM768", curves: []string{p256}},
		{value: "ECDH-SecP384r1MLKEM1024", curves: []string{p384}},
		{value: "ssh-mldsa87-p384", curves: []string{p384}},
		{value: "RSA-P-384", unreadable: true},
		{value: "ECDHE-RSA-AES256-GCM-SHA384"},
		{value: "ffdhe4096", dhBits: []int{4096}},
		{value: "DH15", dhBits: []int{3072}},
		{value: "RSA-ffdhe4096", dhBits: []int{4096}},
		{value: "RSA-DH16", dhBits: []int{4096}},
		{value: "ffdhe2048-ffdhe4096", dhBits: []int{2048, 4096}},
		{value: "DH-modp4096-ffdhe2048", dhBits: []int{4096, 2048}},
		{value: "ML-KEM-1024", params: []int{1024}},
		{value: "ML-KEM-768", params: []int{768}},
		{value: "ML-KEM-1024-768", params: []int{1024, 768}},
		{value: "ML-DSA-87", params: []int{87}},
		{value: "ML-DSA-65-87", params: []int{65, 87}},
	}
	curveValues = []fieldValue{
		{value: "P-384", curves: []string{p384}},
		{value: "nist/P-384", curves: []string{p384}},
		{value: "secp384r1", curves: []string{p384}},
		{value: "ECDSA-P-384", curves: []string{p384}},
		{value: "P-256", curves: []string{p256}},
		{value: "nist/P-521", curves: []string{p521}},
		{value: "X25519", curves: []string{c255}},
		{value: "P-256-P-384", curves: []string{p256, p384}},
		{value: "SecP384r1MLKEM1024", unreadable: true},
		{value: "X25519MLKEM768", unreadable: true},
		{value: "RSA-P-384", unreadable: true},
	}
	sizeValues  = []string{"", "", "", "2048", "3072", "4096"}
	paramValues = []string{"", "", "", "384", "768", "1024", "87"}
	// Another asset's algorithm: a certificate's or a signature's. It never
	// states a fact about this one.
	otherValues = []string{"", "", "", "ECDSA-P-384", "ecdsa-sha2-nistp384", "ffdhe4096", "RSA-4096", "DH-ffdhe8192", "SecP384r1MLKEM1024", "ML-KEM-1024"}
)

// sample is one generated finding: its metadata and the facts its own fields
// state.
type sample struct {
	metadata        map[string]string
	curves          []string
	sizes           []int
	params          []int
	unreadableCurve bool
	dhBits          []int
}

func randomSample(r *rand.Rand) sample {
	s := sample{metadata: map[string]string{}}
	set := func(key, value string) {
		if value != "" {
			s.metadata[key] = value
		}
	}
	for _, field := range []struct {
		key  string
		pool []fieldValue
	}{
		{"algorithmFamily", familyValues},
		{"materialAlgorithm", nameValues},
		{"algorithmName", nameValues},
		{"ellipticCurve", curveValues},
		{"materialCurve", curveValues},
		{"curve", curveValues},
	} {
		v := field.pool[r.IntN(len(field.pool))]
		if r.IntN(2) == 0 && field.key != "algorithmName" {
			v = fieldValue{} // half the samples leave a field out, so few-field metadata is covered too
		}
		set(field.key, v.value)
		s.curves = append(s.curves, v.curves...)
		s.dhBits = append(s.dhBits, v.dhBits...)
		s.params = append(s.params, v.params...)
		s.unreadableCurve = s.unreadableCurve || v.unreadable
	}
	for _, key := range []string{"keyLength", "materialSize"} {
		v := sizeValues[r.IntN(len(sizeValues))]
		set(key, v)
		if v != "" {
			s.sizes = append(s.sizes, positive(v))
		}
	}
	set("algorithmParameterSetIdentifier", paramValues[r.IntN(len(paramValues))])
	set("certificateAlgorithm", otherValues[r.IntN(len(otherValues))])
	set("signatureAlgorithm", otherValues[r.IntN(len(otherValues))])
	return s
}

// single reports whether values hold exactly one value, however often.
func single[T comparable](values []T) bool {
	return len(values) > 0 && !slices.ContainsFunc(values, func(v T) bool { return v != values[0] })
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

// approvalProblem says why an approval is not backed by the asset's own
// fields, or "" when it is.
func approvalProblem(p *profile, f Family, s *sample) string {
	needCurve, needBits, needParam := needs(p, f)
	sizes := s.sizes
	if f.Name == "DH" {
		sizes = append(slices.Clone(sizes), s.dhBits...)
	}
	params := s.params
	if f.PQCStatus == Safe {
		if n := positive(s.metadata["algorithmParameterSetIdentifier"]); n > 0 {
			params = append(slices.Clone(params), n)
		}
	}
	switch {
	case needCurve && (s.unreadableCurve || !single(s.curves)):
		return fmt.Sprintf("needs one curve, own fields state %v (unreadable %v)", s.curves, s.unreadableCurve)
	case needBits && !single(sizes):
		return fmt.Sprintf("needs one key size, own fields state %v", sizes)
	case needParam && !single(params):
		return fmt.Sprintf("needs one parameter set, own fields state %v", params)
	}
	return ""
}

// No profile approves an asset unless every curve, key size and parameter set
// its rules decide by comes from the asset's own fields, and those fields
// agree. Metadata is generated: own fields, a certificate's and a signature's
// algorithm, curves that contradict or repeat, and DH groups on families
// that are not DH.
func TestNoApprovalWithoutOneOwnFact(t *testing.T) {
	const samples = 40000
	r := rand.New(rand.NewPCG(4956, 2026))
	ps := mustProfiles()
	var failures []string
	approvals := 0
	for range samples {
		s := randomSample(r)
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
			if problem := approvalProblem(p, a.Family, &s); problem != "" {
				failures = append(failures, fmt.Sprintf("%v: %s approves %s; %s", s.metadata, v.Profile, a.Family.Name, problem))
			}
		}
	}
	if approvals == 0 {
		t.Fatal("no sample was approved, so the property says nothing")
	}
	for _, f := range failures[:min(len(failures), 25)] {
		t.Error(f)
	}
	if len(failures) > 0 {
		t.Errorf("%d approvals of %d are not backed by one own fact (%d samples)", len(failures), approvals, samples)
	}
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
		{md("algorithmName", "ecdh-sha2-nistp384,ext-info-c"), Approved, otherCurves},
		{md("algorithmName", "ML-KEM-1024", "materialAlgorithm", "ML-DSA-87"), Unverified, "ML-DSA-87"},
	})
	checkProfile(t, "cnsa-1.0", []profileCase{
		{md("algorithmName", "ecdh-sha2-nistp384,mlkem768x25519-sha256"), Unverified, "use Curve P-384"},
		// CNSA 1.0 does not judge ML-KEM, so it cannot approve the list.
		{md("algorithmName", "ecdh-sha2-nistp384,mlkem1024"), "", ""},
	})
}
