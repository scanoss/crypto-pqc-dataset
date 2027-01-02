// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests combine algorithms, curves, sizes, labels and lists, and check
// what must hold for every combination. They know what each generated finding
// states, so they judge the reader without repeating how it reads.

// genAlgorithm is an algorithm as a name spells it.
type genAlgorithm struct {
	name, family string
	// curve is the curve the name itself states, classes those it can use.
	curve   string
	classes []CurveClass
	modulus bool
	// dated families have a rule in NIST's page.
	dated bool
}

var (
	weier = []CurveClass{Weierstrass, PairingFriendly}
	genEC = []genAlgorithm{
		{"EC", "EC", "", []CurveClass{Weierstrass, PairingFriendly, Montgomery, Edwards}, false, true},
		{"ECDSA", "ECDSA", "", weier, false, true},
		{"ECDH", "ECDH", "", []CurveClass{Weierstrass, PairingFriendly, Montgomery}, false, true},
		{"ECDHE", "ECDH", "", []CurveClass{Weierstrass, PairingFriendly, Montgomery}, false, true},
		{"ECMQV", "MQV", "", weier, false, true},
		{"EdDSA", "EdDSA", "", []CurveClass{Edwards}, false, true},
		{"Ed25519", "EdDSA", "other/Ed25519", []CurveClass{Edwards}, false, true},
		{"Ed448", "EdDSA", "other/Ed448", []CurveClass{Edwards}, false, true},
		{"X25519", "ECDH", "other/Curve25519", []CurveClass{Weierstrass, PairingFriendly, Montgomery}, false, true},
		{"ecdsa-sha2-nistp256", "ECDSA", "nist/P-256", weier, false, true},
		{"ECDSA-P384", "ECDSA", "nist/P-384", weier, false, true},
		{"DH21", "ECDH", "nist/P-521", []CurveClass{Weierstrass, PairingFriendly, Montgomery}, false, true},
		{"ES256K", "EC", "secg/secp256k1", []CurveClass{Weierstrass, PairingFriendly, Montgomery, Edwards}, false, true},
	}
	genOther = []genAlgorithm{
		{"RSA", "RSA", "", nil, true, true},
		{"RSA-PSS", "RSA", "", nil, true, true},
		{"DH", "DH", "", nil, true, true},
		{"DSA", "DSA", "", nil, true, true},
		{"ElGamal", "ElGamal", "", nil, true, false},
		{"ECIES", "ECIES", "", nil, false, false},
		{"SM2", "SM2", "", nil, false, false},
		{"Schnorr", "Schnorr", "", nil, false, false},
		{"Paillier", "Paillier", "", nil, false, false},
		{"SRP", "SRP", "", nil, false, false},
	}
	genCurves = []string{
		"", "nist/P-192", "nist/P-224", "nist/P-256", "nist/P-384", "nist/P-521", "nist/K-233", "nist/K-409",
		"nist/B-163", "nist/B-571", "secg/secp256k1", "brainpool/brainpoolP384r1", "other/Curve25519",
		"other/Curve448", "other/Ed25519", "other/Ed448",
	}
	genSizes = []int{0, 112, 128, 163, 192, 224, 233, 255, 256, 384, 409, 448, 512, 521, 571, 1024, 2047, 2048, 3072, 4096}
)

// curveDates are NIST's dates by curve, from the catalog and not the profile.
func curveDates(t *testing.T) map[string]dated {
	t.Helper()
	out := map[string]dated{}
	for _, r := range readNISTCatalog(t).Records {
		if r.ID != "ecdsa" && r.ID != "eddsa" {
			continue
		}
		for i := range r.Status {
			if s := &r.Status[i]; slices.Contains(s.Uses, "sign") {
				want := s.want(t)
				for _, name := range s.Parameters.Curve {
					out[catalogCurve(name)] = dated{want.Status, want.DeprecatedAfter, want.DisallowedAfter, nil}
				}
			}
		}
	}
	return out
}

func datedOf(metadata map[string]string) (dated, AssetDeadline) {
	a, _ := AssetFromMetadata(metadata)
	d, _ := NISTDeadline(a)
	return dated{d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Missing}, d
}

// later reports dates after others; no date is the latest.
func (d *dated) later(e *dated) bool {
	rank := func(d *dated) [2]int {
		if d.status == "" {
			return [2]int{9999, 9999}
		}
		return [2]int{d.disallowed, d.deprecated} // 0 is already
	}
	x, y := rank(d), rank(e)
	return slices.Compare(x[:], y[:]) > 0
}

func (d *dated) same(e *dated) bool {
	return d.status == e.status && d.deprecated == e.deprecated && d.disallowed == e.disallowed
}

// citedFamilies are the families of the rule a deadline cites.
func citedFamilies(d *AssetDeadline) []string {
	ps := mustProfiles()
	for i := range ps {
		for j := range ps[i].Rules {
			if r := &ps[i].Rules[j]; ps[i].ID == nistTransitionsID && strings.HasSuffix(d.Citation, " — "+r.Clause) {
				return r.Families
			}
		}
	}
	return nil
}

func oidOf(curve string) string {
	for oid, name := range standardOIDs {
		if c, _ := ResolveCurve(name); c.Name == curve {
			return oid
		}
	}
	return ""
}

// genCurveSizes are the sizes producers give a key on each curve: of the field
// and, where it differs, of the encoding.
var genCurveSizes = map[string][]int{
	"nist/P-192": {192}, "nist/P-224": {224}, "nist/P-256": {256}, "nist/P-384": {384}, "nist/P-521": {521, 528},
	"nist/K-233": {233, 240}, "nist/K-409": {409, 416}, "nist/B-163": {163, 168}, "nist/B-571": {571, 576},
	"other/Ed25519": {255, 256}, "other/Ed448": {448, 456},
}

// One algorithm with a curve field and a size field: the date is certain
// exactly when every fact can be the algorithm's own and they agree, it is then
// the catalog's, and the algorithm cited is always the one stated.
func TestGeneratedFactsOfOneAlgorithm(t *testing.T) {
	t.Parallel()
	dates := curveDates(t)
	cases := 0
	for _, alg := range slices.Concat(genEC, genOther) {
		for _, curve := range genCurves {
			for _, spelling := range distinct([]string{curve, oidOf(curve)}) {
				for _, size := range genSizes {
					for _, context := range []map[string]string{{}, {"protocolType": "tls"}, {"algorithmFamily": alg.family}} {
						m := maps.Clone(context)
						m["algorithmName"] = alg.name
						if spelling != "" {
							m["ellipticCurve"] = spelling
						}
						if size > 0 {
							m["keyLength"] = strconv.Itoa(size)
						}
						cases++
						checkOneAlgorithm(t, m, &alg, curve, size, dates)
					}
				}
			}
		}
	}
	t.Logf("%d findings", cases)
}

func checkOneAlgorithm(t *testing.T, m map[string]string, alg *genAlgorithm, curve string, size int, dates map[string]dated) {
	t.Helper()
	got, d := datedOf(m)
	if !alg.dated {
		if got.status != "" {
			t.Errorf("%v: %s, which NIST does not name, has %+v", m, alg.family, got)
		}
		return
	}
	if got.status != "" && !slices.Contains(citedFamilies(&d), alg.family) {
		t.Errorf("%v: cites %q", m, d.Citation)
	}
	var want dated
	certain := false
	stated := curve
	if alg.curve != "" {
		stated = alg.curve
	}
	switch {
	case alg.family == "DSA":
		want, certain = already, curve == ""
	case alg.family == "RSA":
		certain = curve == "" && size >= 512
		want = from2028
		if size > 0 && size < 2048 {
			want = already
		}
	case alg.modulus: // DH: a size names no group, but under 2048 bits none is allowed
		certain = curve == "" && size >= 512 && size < 2048
		want = already
	default:
		c := curveNamed(stated)
		certain = stated != "" && (curve == "" || curve == stated) && slices.Contains(alg.classes, c.Class) &&
			(size == 0 || slices.Contains(genCurveSizes[stated], size))
		want = dates[stated]
	}
	switch {
	case certain && (!got.same(&want) || d.Inferred):
		t.Errorf("%v: got %+v, inferred %v; want %+v", m, got, d.Inferred, want)
	case !certain && got.status != "" && !d.Inferred:
		t.Errorf("%v: certain %+v with an unknown or leftover fact", m, got)
	case !certain && got.status == "" && (alg.curve == "" && curve == "" || dates[stated].status != ""):
		t.Errorf("%v: a doubtful fact removed the date", m)
	}
}

// One size or curve beside two algorithms that can both have it belongs to
// neither for certain: the date is inferred, unless it needs no such fact.
func TestGeneratedFactsOfTwoAlgorithms(t *testing.T) {
	dates := curveDates(t)
	cases := 0
	for _, a := range slices.Concat(genEC, genOther) {
		for _, b := range slices.Concat(genEC, genOther) {
			if a.family == b.family || a.curve != "" || b.curve != "" || !a.dated || !b.dated || a.family == "EC" || b.family == "EC" {
				continue
			}
			for _, n := range genSizes {
				cases++
				m := md("algorithmName", a.name+","+b.name, "keyLength", strconv.Itoa(n))
				got, d := datedOf(m)
				certain := a.family == "DSA" || b.family == "DSA" ||
					(a.modulus != b.modulus && n >= 512 && n < 2048) // such a size is no curve's
				if !certain && !d.Inferred {
					t.Errorf("%v: got %+v, inferred %v", m, got, d.Inferred)
				}
			}
			for _, curve := range genCurves[1:] {
				cases++
				m := md("algorithmName", a.name+","+b.name, "ellipticCurve", curve)
				got, d := datedOf(m)
				class := curveNamed(curve).Class
				if slices.Contains(a.classes, class) && slices.Contains(b.classes, class) && dates[curve].status != Disallowed && !d.Inferred {
					t.Errorf("%v: got a certain %+v", m, got)
				}
			}
		}
	}
	t.Logf("%d findings", cases)
}

// genEntries are entries a list can hold.
var genEntries = []string{
	"X25519", "X448", "secp256r1", "secp384r1", "Ed25519", "Ed448", "ffdhe2048", "RSA", "ECDSA", "ECDH",
	"rsa_pss_rsae_sha256", "X25519MLKEM768", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-CHACHA20-POLY1305", "!secp192r1", "-DSA", "TLS_AES_128_GCM_SHA256",
}

var genFacts = []map[string]string{
	{"ellipticCurve": "P-256"},
	{"ellipticCurve": "secp384r1"},
	{"ellipticCurve": "1.3.132.0.35"},
	{"ellipticCurve": "X25519"},
	{"ellipticCurve": "my-curve"},
	{"ellipticCurve": "unknown"},
	{"materialCurve": "P-192"},
	{"curve": "Ed448"},
	{"keyLength": "128"},
	{"keyLength": "256"},
	{"keyLength": "384"},
	{"materialSize": "521"},
	{"keyLength": "1024"},
	{"materialSize": "2048"},
	{"algorithmPadding": "PKCS1v15"},
	{"operation": "encrypt"},
	{"operation": "sign"},
	{"algorithmFamily": "ECDH"},
	{"algorithmFamily": "ECDSA"},
	{"algorithmFamily": "RSA"},
	{"materialAlgorithm": "EC"},
	{"algorithmFamily": "DSA"},
}

// Every list of up to three entries has one date, whatever their order and
// field, and no added entry or fact makes a certain date later or gone.
func TestGeneratedLists(t *testing.T) {
	t.Parallel()
	cases := 0
	read := func(m map[string]string) (dated, bool) {
		cases++
		got, d := datedOf(m)
		return got, d.Inferred
	}
	list := func(field string, entries ...string) map[string]string {
		return map[string]string{"protocolType": "tls", field: strings.Join(entries, ":")}
	}
	check := func(m map[string]string, base *dated, inferredBase bool) {
		got, in := read(m)
		if base.status != "" && !inferredBase && got.later(base) {
			t.Errorf("%v: %+v, inferred %v, is later than %+v without the added fact", m, got, in, *base)
		}
	}
	for i, a := range genEntries {
		alone, aloneInferred := read(list("protocolCipherSuites", a))
		for _, fact := range genFacts {
			m := list("protocolCipherSuites", a)
			maps.Copy(m, fact)
			check(m, &alone, aloneInferred)
		}
		for j, b := range genEntries[i+1:] {
			pair, pairInferred := read(list("protocolCipherSuites", a, b))
			check(list("protocolCipherSuites", a, b), &alone, aloneInferred)
			swapped, swappedInferred := read(list("protocolCipherSuites", b, a))
			if !pair.same(&swapped) || pairInferred != swappedInferred || !slices.Equal(pair.missing, swapped.missing) {
				t.Errorf("%s:%s gives %+v, the other order %+v", a, b, pair, swapped)
			}
			for _, fact := range genFacts {
				m, n := list("protocolCipherSuites", a, b), list("protocolCipherSuites", b, a)
				maps.Copy(m, fact)
				maps.Copy(n, fact)
				check(m, &pair, pairInferred)
				x, _ := read(m)
				if y, _ := read(n); !x.same(&y) || !slices.Equal(x.missing, y.missing) {
					t.Errorf("%v gives %+v, the other order %+v", m, x, y)
				}
			}
			for _, c := range genEntries[i+1+j+1:] {
				three, in := read(list("protocolCipherSuites", a, b, c))
				if pair.status != "" && !pairInferred && three.later(&pair) {
					t.Errorf("%s:%s:%s gives %+v, later than %+v without the last", a, b, c, three, pair)
				}
				if x, y := read(list("protocolCipherSuites", c, a, b)); !x.same(&three) || y != in || !slices.Equal(x.missing, three.missing) {
					t.Errorf("%s:%s:%s gives %+v, another order %+v", a, b, c, three, x)
				}
			}
		}
	}
	t.Logf("%d findings", cases)
}

// The name of a suite states its algorithms and no size or curve of theirs: the
// key exchange alone decides the date, whatever cipher and digest follow.
func TestGeneratedSuites(t *testing.T) {
	ciphers := []string{
		"AES_128_CBC_SHA", "AES_256_GCM_SHA384", "AES_128_CCM_8", "CHACHA20_POLY1305_SHA256", "CAMELLIA_256_CBC_SHA384",
		"ARIA_128_GCM_SHA256", "3DES_EDE_CBC_SHA", "RC4_128_MD5", "RC4_128_SHA", "NULL_SHA256", "SEED_CBC_SHA", "IDEA_CBC_SHA",
		"AES_128_CCM", "AES_256_CBC_SHA256", "DES_CBC_SHA", "ARIA_256_CBC_SHA384", "CAMELLIA_128_GCM_SHA256", "NULL_MD5",
	}
	openSSL := []string{
		"AES128-SHA", "AES256-SHA256", "AES256-GCM-SHA384", "AES128-CCM8", "CHACHA20-POLY1305", "CAMELLIA256-SHA",
		"ARIA128-GCM-SHA256", "DES-CBC3-SHA", "RC4-SHA", "SEED-SHA",
	}
	unknownCurve, unknownKey, unknownGroup := inferred(now2027, FactCurve), inferred(from2028, FactKeyBits), inferred(from2028, FactDHGroup, FactKeyBits)
	for exchange, want := range map[string]dated{
		"RSA": already, "RSA_PSK": already, "DHE_DSS": already,
		"ECDHE_RSA": unknownCurve, "ECDHE_ECDSA": unknownCurve, "ECDH_RSA": unknownCurve, "ECDHE_PSK": unknownCurve,
		"DHE_RSA": unknownGroup, "DHE_PSK": unknownGroup, "SRP_SHA_RSA": unknownKey, "PSK": none,
	} {
		for _, cipher := range ciphers {
			checkDated(t, md("protocolType", "tls", "protocolCipherSuites", "TLS_"+exchange+"_WITH_"+cipher), want)
		}
		if !strings.Contains(exchange, "DHE_") {
			continue // OpenSSL's names leave it out or shorten it
		}
		for _, cipher := range openSSL {
			checkDated(t, md("protocolType", "tls", "protocolCipherSuites", strings.ReplaceAll(exchange, "_", "-")+"-"+cipher), want)
		}
	}
}

// Outside TLS, a fact added to a certain finding never gives a later date, and
// one that contradicts it is never certain.
func TestGeneratedConflicts(t *testing.T) {
	bases := []map[string]string{
		md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384"), md("algorithmName", "ecdsa-sha2-nistp384"),
		md("algorithmFamily", "ECDH", "ellipticCurve", "P-521", "keyLength", "521"), md("algorithmName", "Ed448"),
		md("algorithmFamily", "RSA", "keyLength", "3072"), md("algorithmName", "RSA-OAEP-256", "keyLength", "2048"),
		md("algorithmName", "diffie-hellman-group14-sha256"), md("algorithmName", "MQV-ffdhe3072"),
		md("algorithmFamily", "RSA", "algorithmName", "RSASSA-PKCS1-v1_5", "keyLength", "4096"),
	}
	conflicts := []map[string]string{
		{"materialCurve": "P-256"},
		{"materialCurve": "1.2.840.10045.3.1.1"},
		{"materialCurve": "Ed25519"},
		{"curve": "my-curve"},
		{"materialSize": "1024"},
		{"materialSize": "256"},
		{"materialSize": "8192"},
		{"materialSize": "233"},
		{"materialSize": "333"},
	}
	for _, base := range bases {
		want, d := datedOf(base)
		if d.Inferred || want.status == "" {
			t.Fatalf("%v: not certain: %+v", base, want)
		}
		for i, a := range conflicts {
			for _, b := range conflicts[i:] {
				m := maps.Clone(base)
				maps.Copy(m, a)
				maps.Copy(m, b)
				if got, d := datedOf(m); !d.Inferred || got.later(&want) {
					t.Errorf("%v: got %+v, inferred %v; without the conflict %+v", m, got, d.Inferred, want)
				}
			}
		}
	}
}
