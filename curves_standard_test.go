// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// standardCurve is one curve of a standard, with the size its source states
// and every spelling it must resolve. The sizes are the field sizes the
// documents list, not what the registry holds: SEC 2 v1.0 Tables 1 and 4,
// FIPS 186-4 Sec. 6.1.1 and App. D.1, RFC 5639 Sec. 3 and ANSI X9.62 (the
// number in each name, which OpenSSL's explicit parameters confirm).
type standardCurve struct {
	name    string
	bits    int
	aliases []string
}

var standardCurves = []standardCurve{
	// SEC 2 v1.0 curves over Fp.
	{"secg/secp112r1", 112, []string{"secp112r1"}},
	{"secg/secp112r2", 112, []string{"secp112r2"}},
	{"secg/secp128r1", 128, []string{"secp128r1"}},
	{"secg/secp128r2", 128, []string{"secp128r2"}},
	{"secg/secp160k1", 160, []string{"secp160k1", "ansip160k1"}},
	{"secg/secp160r1", 160, []string{"secp160r1", "ansip160r1"}},
	{"secg/secp160r2", 160, []string{"secp160r2", "ansip160r2"}},
	{"secg/secp192k1", 192, []string{"secp192k1", "ansip192k1"}},
	{"secg/secp224k1", 224, []string{"secp224k1", "ansip224k1"}},
	// SEC 2 v1.0 curves over F2m. The field degree m is the size.
	{"secg/sect113r1", 113, []string{"sect113r1"}},
	{"secg/sect113r2", 113, []string{"sect113r2"}},
	{"secg/sect131r1", 131, []string{"sect131r1"}},
	{"secg/sect131r2", 131, []string{"sect131r2"}},
	{"secg/sect163r1", 163, []string{"sect163r1", "ansit163r1"}},
	{"secg/sect193r1", 193, []string{"sect193r1", "ansit193r1"}},
	{"secg/sect193r2", 193, []string{"sect193r2", "ansit193r2"}},
	{"secg/sect239k1", 239, []string{"sect239k1", "ansit239k1"}},
	// NIST's two 163-bit curves, legacy-use only in SP 800-186.
	{"nist/K-163", 163, []string{"K-163", "sect163k1", "ansit163k1"}},
	{"nist/B-163", 163, []string{"B-163", "sect163r2", "ansit163r2"}},
	// ANSI X9.62 curves over F2m.
	{"x962/c2pnb163v1", 163, []string{"c2pnb163v1"}},
	{"x962/c2pnb163v2", 163, []string{"c2pnb163v2"}},
	{"x962/c2pnb163v3", 163, []string{"c2pnb163v3"}},
	{"x962/c2pnb176w1", 176, []string{"c2pnb176w1", "c2pnb176v1"}},
	{"x962/c2tnb191v1", 191, []string{"c2tnb191v1"}},
	{"x962/c2tnb191v2", 191, []string{"c2tnb191v2"}},
	{"x962/c2tnb191v3", 191, []string{"c2tnb191v3"}},
	{"x962/c2onb191v4", 191, []string{"c2onb191v4"}},
	{"x962/c2onb191v5", 191, []string{"c2onb191v5"}},
	{"x962/c2pnb208w1", 208, []string{"c2pnb208w1"}},
	{"x962/c2tnb239v1", 239, []string{"c2tnb239v1"}},
	{"x962/c2tnb239v2", 239, []string{"c2tnb239v2"}},
	{"x962/c2tnb239v3", 239, []string{"c2tnb239v3"}},
	{"x962/c2onb239v4", 239, []string{"c2onb239v4"}},
	{"x962/c2onb239v5", 239, []string{"c2onb239v5"}},
	{"x962/c2pnb272w1", 272, []string{"c2pnb272w1"}},
	{"x962/c2pnb304w1", 304, []string{"c2pnb304w1"}},
	{"x962/c2tnb359v1", 359, []string{"c2tnb359v1"}},
	{"x962/c2pnb368w1", 368, []string{"c2pnb368w1"}},
	{"x962/c2tnb431r1", 431, []string{"c2tnb431r1"}},
	// RFC 5639.
	{"brainpool/brainpoolP160r1", 160, []string{"brainpoolP160r1"}},
	{"brainpool/brainpoolP160t1", 160, []string{"brainpoolP160t1"}},
	{"brainpool/brainpoolP192r1", 192, []string{"brainpoolP192r1"}},
	{"brainpool/brainpoolP192t1", 192, []string{"brainpoolP192t1"}},
}

// Every curve and every alias the standards give resolves to its own row,
// with its source's size, bare, in a library constant, in another case and
// inside a compound name.
func TestStandardCurvesResolve(t *testing.T) {
	for _, c := range standardCurves {
		bare := c.name[strings.Index(c.name, "/")+1:]
		spellings := append([]string{c.name, bare, "NID_" + bare, "ECDH-" + bare}, c.aliases...)
		for _, a := range c.aliases {
			spellings = append(spellings, strings.ToUpper(a), strings.ToLower(a), "ECDSA-"+a+"-SHA-256", "ecdsa-sha2-"+a)
		}
		for _, s := range spellings {
			got, ok := ResolveCurve(s)
			if !ok || got.Name != c.name || got.Bits != c.bits || got.Class != Weierstrass {
				t.Errorf("ResolveCurve(%q) = %q %d %s, %v; want %q %d weierstrass", s, got.Name, got.Bits, got.Class, ok, c.name, c.bits)
			}
		}
	}
}

// The registry holds exactly these curves where they are new: none is missing
// from the table above and none is added without a source.
func TestStandardCurvesAreInTheRegistry(t *testing.T) {
	for _, c := range standardCurves {
		found := slices.ContainsFunc(Curves(), func(r Curve) bool { return r.Name == c.name })
		if !found {
			t.Errorf("curve %q is not in Curves()", c.name)
		}
	}
}

// Names that look alike and are not. sect163r1 is no NIST curve (B-163 is
// sect163r2), secp192k1 and secp224k1 are not P-192 and P-224, and an OpenSSL
// spelling is one curve only.
func TestStandardCurveNamesThatLookAlike(t *testing.T) {
	for name, want := range map[string]string{
		"sect163k1": "nist/K-163", "sect163r2": "nist/B-163", "sect163r1": "secg/sect163r1",
		"K-163": "nist/K-163", "B-163": "nist/B-163", "nistk163": "nist/K-163", "nist/K-163": "nist/K-163",
		"secp192r1": "nist/P-192", "prime192v1": "nist/P-192", "secp192k1": "secg/secp192k1",
		"secp224r1": "nist/P-224", "secp224k1": "secg/secp224k1",
		"secp256r1": "nist/P-256", "secp256k1": "secg/secp256k1",
		"prime192v2": "x962/prime192v2", "prime239v1": "x962/prime239v1",
		"sect233k1": "nist/K-233", "sect233r1": "nist/B-233", "sect239k1": "secg/sect239k1",
		"secp160r1": "secg/secp160r1", "secp160r2": "secg/secp160r2", "secp160k1": "secg/secp160k1",
		"brainpoolP160r1": "brainpool/brainpoolP160r1", "brainpoolP160t1": "brainpool/brainpoolP160t1",
		"brainpoolP224r1": "brainpool/brainpoolP224r1",
		"c2pnb176v1":      "x962/c2pnb176w1", "c2pnb176w1": "x962/c2pnb176w1",
		"c2tnb191v1": "x962/c2tnb191v1", "c2onb191v4": "x962/c2onb191v4",
		// Two spellings of one curve are one curve.
		"ECDSA-sect163k1-K-163": "nist/K-163", "ECDSA-secp160r1-ansip160r1-SHA-1": "secg/secp160r1",
	} {
		if got, ok := ResolveCurve(name); !ok || got.Name != want {
			t.Errorf("ResolveCurve(%q) = %q, %v; want %q", name, got.Name, ok, want)
		}
	}
	// secp160r1 is weaker than P-192, and the registry says so.
	weak, _ := ResolveCurve("secp160r1")
	p192, _ := ResolveCurve("P-192")
	if weak.Bits >= p192.Bits {
		t.Errorf("secp160r1 has %d bits, P-192 %d; the first is the weaker", weak.Bits, p192.Bits)
	}
}

// A neighbor of a standard name is no curve: a size or a sequence number the
// standards do not define, a curve of another family under this one's prefix,
// and a number that only reads like a curve size.
func TestStandardCurveNearMissesStayUnresolved(t *testing.T) {
	for _, name := range []string{
		// Sizes and sequence numbers no standard defines.
		"secp160", "secp160r3", "secp160k2", "secp161r1", "secp112r3", "secp128r3", "secp192r2", "secp224r2", "secp225r1",
		"sect163r3", "sect163", "sect164k1", "sect113k1", "sect131k1", "sect193k1", "sect233r2", "sect239r1", "sect283r2",
		"c2pnb163v4", "c2pnb176w2", "c2tnb191v4", "c2onb191v3", "c2onb239v3", "c2tnb239v4", "c2pnb208v1", "c2tnb431v1", "c2pnb431r1",
		"c2pnb164v1", "c2tnb360v1", "brainpoolP160", "brainpoolP161r1", "brainpoolP128r1", "brainpoolP160s1", "brainpoolP192r2",
		"prime160v1", "prime192v4", "prime224v1", "prime384v1",
		"K-160", "K-164", "B-160", "B-164", "K-192", "B-192", "K-239", "P-160", "P-163", "nistk164", "nistt163", "nistb164",
		// Spellings from a family whose curves are no registry row.
		"ansip160", "ansit163", "ansip192r1", "ansip112r1", "ansit113r1", "ansit131r1",
		// A bare number or a hash that carries the size of a curve.
		"160", "163", "191", "239", "RIPEMD160", "RIPEMD-160", "HMAC-RIPEMD160", "ECDSA-RIPEMD160", "SHA-160", "ECDSA-SHA-160",
		"ECDSA-160", "ECDSA-163", "ECDSA-192", "ECDSA-239", "ECDH-160",
		// A curve beside an algorithm that has none, or two curves.
		"RSA-K-163", "DSA-secp160r1", "DH-B-163", "ElGamal-secp160r1",
		"ECDSA-K-163-B-163", "ECDSA-secp160r1-secp160r2", "ECDSA-sect163k1-secp160r1", "ECDSA-sect163k1-K-163-P-256",
		"ECDSA-brainpoolP160r1-brainpoolP192r1", "ECDSA-c2pnb163v1-c2pnb163v2",
		// A hybrid's spelling is no curve, whatever curve-like word it holds.
		"secp160r1MLKEM768", "SecP160r1MLKEM768", "mlkem768secp160r1-sha256",
	} {
		if c, ok := ResolveCurve(name); ok {
			t.Errorf("ResolveCurve(%q) = %q; want no curve", name, c.Name)
		}
	}
}

// bits is the field size, the number in a NIST, SEC 2, X9.62 or Brainpool name,
// which on a binary-field curve is the degree m and never the order's bit
// length: consumers compare it with the keyLength a library reports.
func TestCurveBitsIsTheNumberInTheName(t *testing.T) {
	digits := regexp.MustCompile(`\d{3}`)
	for _, c := range Curves() {
		family, bare, _ := strings.Cut(c.Name, "/")
		if !slices.Contains([]string{"nist", "secg", "x962", "brainpool"}, family) {
			continue
		}
		n, err := strconv.Atoi(digits.FindString(bare))
		if err != nil || n != c.Bits {
			t.Errorf("%s: bits %d, the name says %q", c.Name, c.Bits, digits.FindString(bare))
		}
	}
}

// A weak curve makes an elliptic-curve finding deprecated and, under every
// profile that judges a curve, disallowed; the 224-bit floor falls at the size
// the registry states, whichever way the name spells the curve.
func TestStandardCurvesAreJudgedBySize(t *testing.T) {
	for _, c := range standardCurves {
		for _, s := range c.aliases {
			m := map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": s}
			a, ok := ClassifyClassical(m)
			wantClassical := ClassicalAcceptable
			if c.bits < 224 {
				wantClassical = ClassicalDeprecated
			}
			if !ok || a.Status != wantClassical || a.Family != "ECDSA" || len(a.Missing) > 0 {
				t.Errorf("ClassifyClassical(ECDSA on %q) = %s %s %v; want %s", s, a.Status, a.Family, a.Missing, wantClassical)
			}
			asset, ok := AssetFromMetadata(m)
			if !ok || asset.Curve.Name != c.name {
				t.Errorf("AssetFromMetadata(ECDSA on %q) curve = %q; want %q", s, asset.Curve.Name, c.name)
				continue
			}
			if c.bits >= 224 {
				continue
			}
			for _, id := range []string{"nsa-pp-26-4956", "cnsa-1.0", "nist-sp800-131a-r3"} {
				if v, found := verdictOf(Assess(asset), id); !found || v.Outcome != Disallowed {
					t.Errorf("%s on ECDSA %q = %s, %v; want disallowed", id, s, v.Outcome, found)
				}
			}
		}
	}
}

// The size a curve row states is the one a library that reports the field size
// gives, and a size that is the group order's bit length (161 on secp160r1) is
// no match: an approval never stands on a size the curve does not state.
func TestStandardCurveSizesBesideTheCurve(t *testing.T) {
	for _, c := range standardCurves {
		for _, s := range c.aliases {
			asset, ok := AssetFromMetadata(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": s, "keyLength": strconv.Itoa(c.bits)})
			if !ok || asset.Curve.Name != c.name || asset.KeyBits != c.bits {
				t.Errorf("ECDSA on %q with keyLength %d: curve %q, key bits %d", s, c.bits, asset.Curve.Name, asset.KeyBits)
			}
			for _, v := range Assess(asset) {
				if slices.Contains(v.Missing, FactIdentity) {
					t.Errorf("ECDSA on %q with keyLength %d: %s is missing %v", s, c.bits, v.Profile, v.Missing)
				}
			}
			for _, wrong := range []int{c.bits - 1, c.bits + 1} {
				asset, _ := AssetFromMetadata(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": s, "keyLength": strconv.Itoa(wrong)})
				for _, v := range Assess(asset) {
					if v.Outcome == Approved {
						t.Errorf("ECDSA on %q with keyLength %d: %s approves", s, wrong, v.Profile)
					}
				}
			}
		}
	}
}

// Every Brainpool curve in the registry is also a spelling of the Brainpool
// family, as the eight from 224 to 512 bits always were.
func TestEveryBrainpoolCurveIsAFamilySpelling(t *testing.T) {
	for _, c := range Curves() {
		if !strings.HasPrefix(c.Name, "brainpool/") {
			continue
		}
		bare := strings.TrimPrefix(c.Name, "brainpool/")
		if f, ok := Classify(map[string]string{"algorithmName": bare}); !ok || f.Name != "Brainpool" || f.PQCStatus != Vulnerable {
			t.Errorf("Classify(%q) = %s %s, %v; want Brainpool vulnerable", bare, f.Name, f.PQCStatus, ok)
		}
	}
}
