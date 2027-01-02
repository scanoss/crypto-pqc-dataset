// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// nistCatalog is testdata/nist-crypto-status.json, a recorded extract of NIST's catalog.
type nistCatalog struct {
	Page    string       `json:"page"`
	Records []nistRecord `json:"records"`
}

type nistRecord struct {
	ID     string       `json:"id"`
	Status []nistStatus `json:"status"`
}

type nistStatus struct {
	Uses       []string `json:"uses"`
	Parameters struct {
		Curve            []string  `json:"curve"`
		ModulusBits      *nistSize `json:"modulus_bits"`
		PBits            *nistSize `json:"p_bits"`
		DomainParameters []string  `json:"domain_parameters"`
	} `json:"parameters"`
	Timeline []struct{ Status, From, Until string } `json:"timeline"`
}

type nistSize struct{ GTE, LT int }

func (s nistSize) holds(bits int) bool { return bits >= s.GTE && (s.LT == 0 || bits < s.LT) }

func readNISTCatalog(t *testing.T) nistCatalog {
	t.Helper()
	b, err := os.ReadFile("testdata/nist-crypto-status.json")
	if err != nil {
		t.Fatal(err)
	}
	var c nistCatalog
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// nistFamilies are the families each catalog record dates.
var nistFamilies = map[string][]string{
	"ecdsa": {"ECDSA", "EC"}, "ecdh": {"ECDH", "EC"}, "ecmqv": {"MQV"}, "eddsa": {"EdDSA", "EC"},
	"ffdh": {"DH"}, "ffmqv": {"MQV"}, "dsa": {"DSA"},
	"rsa-kas": {"RSA"}, "rsa-oaep": {"RSA"}, "rsassa-pkcs1-v1_5": {"RSA"}, "rsassa-pss": {"RSA"},
	"rsa-ke-nonconforming": {"RSA"}, // as PKCS #1 v1.5 encryption
	"rsa-x9-31":            {"RSA"}, // as the X9.31 scheme
}

// nistNotEncoded are the records no family can carry: they depend on the
// scheme or on conformance to a standard, not on a curve or key size.
var nistNotEncoded = map[string]bool{
	"ffc-ka-nonconforming": true, "ecc-ka-nonconforming": true,
}

// catalogCurve is the registry name of a catalog curve.
func catalogCurve(name string) string {
	switch name {
	case "edwards25519":
		return "other/Ed25519"
	case "edwards448":
		return "other/Ed448"
	}
	return "nist/" + name
}

// assets lists one asset of family f per curve, size or group a status covers.
func (s *nistStatus) assets(t *testing.T, f Family) []Asset {
	t.Helper()
	p := s.Parameters
	var out []Asset
	for _, name := range p.Curve {
		c, ok := ResolveCurve(catalogCurve(name))
		if !ok {
			t.Fatalf("catalog curve %s is not in the registry", name)
		}
		out = append(out, Asset{Family: f, Curve: c})
	}
	if p.ModulusBits != nil {
		for _, bits := range []int{1024, 2047, 2048, 3072, 4096} {
			if p.ModulusBits.holds(bits) {
				out = append(out, Asset{Family: f, KeyBits: bits})
			}
		}
	}
	if p.PBits != nil {
		for _, g := range DHGroups() {
			kind := "safe-prime"
			if strings.HasPrefix(g.Name, "rfc5114") {
				kind = "FIPS 186-type"
			}
			if p.PBits.holds(g.Bits) && (len(p.DomainParameters) == 0 || slices.Contains(p.DomainParameters, kind)) {
				out = append(out, Asset{Family: f, DHGroup: g, KeyBits: g.Bits})
			}
		}
	}
	if len(out) == 0 {
		out = append(out, Asset{Family: f})
	}
	return out
}

// want reads the schedule off a timeline: the first status, and the year each
// later one begins after.
func (s *nistStatus) want(t *testing.T) AssetDeadline {
	t.Helper()
	outcomes := map[string]Outcome{"acceptable": Approved, "deprecated": Deprecated, "disallowed": Disallowed}
	d := AssetDeadline{Status: outcomes[s.Timeline[0].Status]}
	for _, step := range s.Timeline[1:] {
		from, err := time.Parse(time.DateOnly, step.From)
		if err != nil || from.YearDay() != 1 {
			t.Fatalf("status %s from %q does not begin a year", step.Status, step.From)
		}
		switch step.Status {
		case "deprecated":
			d.DeprecatedAfter = from.Year() - 1
		case "disallowed":
			d.DisallowedAfter = from.Year() - 1
		default:
			t.Fatalf("unexpected later status %s", step.Status)
		}
	}
	return d
}

// wantVerdict is want as Assess gives it: the last day before each change.
func (s *nistStatus) wantVerdict(t *testing.T) Verdict {
	t.Helper()
	v := Verdict{Outcome: Deprecated}
	if len(s.Timeline) == 1 && s.Timeline[0].Status == "disallowed" {
		v.Outcome = Disallowed
	}
	for _, step := range s.Timeline[1:] {
		from, err := time.Parse(time.DateOnly, step.From)
		if err != nil {
			t.Fatal(err)
		}
		if step.Status == "deprecated" {
			v.DeprecatedAfter = from.AddDate(0, 0, -1)
		} else {
			v.DisallowedAfter = from.AddDate(0, 0, -1)
		}
	}
	return v
}

func nistVerdict(a *Asset) Verdict {
	for _, v := range Assess(*a) {
		if v.Profile == nistTransitionsID {
			return v
		}
	}
	return Verdict{}
}

// Every date the package gives for new use is the one in NIST's catalog, to the day.
func TestNISTDeadlinesMatchTheCatalog(t *testing.T) {
	c := readNISTCatalog(t)
	checked := map[string]int{}
	for _, r := range c.Records {
		if nistNotEncoded[r.ID] {
			continue
		}
		if nistFamilies[r.ID] == nil {
			t.Errorf("catalog record %s is neither mapped to a family nor listed as not encoded", r.ID)
		}
		for i := range r.Status {
			s := &r.Status[i]
			if !slices.Contains(s.Uses, "sign") && !slices.Contains(s.Uses, "ke-initiate") {
				continue // legacy use
			}
			want, verdict := s.want(t), s.wantVerdict(t)
			for _, name := range nistFamilies[r.ID] {
				f, _, _ := Resolve(name)
				for _, a := range s.assets(t, f) {
					if r.ID == "rsa-ke-nonconforming" {
						a.scheme = schemePKCS1Encryption
					}
					if r.ID == "rsa-x9-31" {
						a.scheme = schemeX931
					}
					if v := nistVerdict(&a); v.Outcome != verdict.Outcome || !v.DeprecatedAfter.Equal(verdict.DeprecatedAfter) ||
						!v.DisallowedAfter.Equal(verdict.DisallowedAfter) {
						t.Errorf("%s %s%s %d: Assess gives %+v, want %+v", name, a.Curve.Name, a.DHGroup.Name, a.KeyBits, v, verdict)
					}
					got, ok := NISTDeadline(a)
					if !ok || got.Inferred || got.Status != want.Status ||
						got.DeprecatedAfter != want.DeprecatedAfter || got.DisallowedAfter != want.DisallowedAfter {
						t.Errorf("%s %s%s %d: got %+v, %v; want %+v", name, a.Curve.Name, a.DHGroup.Name, a.KeyBits, got, ok, want)
					}
					if got.Source != SourceNISTTransitions || got.URL != c.Page || got.Citation == "" {
						t.Errorf("%s: does not cite the NIST page: %+v", name, got)
					}
					checked[r.ID]++
				}
			}
		}
	}
	if want := map[string]int{
		"ecdsa": 30, "ecdh": 30, "ecmqv": 15, "eddsa": 4, "ffdh": 16, "ffmqv": 16, "dsa": 1,
		"rsa-kas": 5, "rsa-oaep": 5, "rsassa-pkcs1-v1_5": 5, "rsassa-pss": 5,
		"rsa-ke-nonconforming": 1, "rsa-x9-31": 1,
	}; !maps.Equal(checked, want) {
		t.Errorf("cases checked %v, want %v", checked, want)
	}
}

// A curve the catalog does not name has no NIST date, whatever its family. One
// it does name, and a key-agreement curve under a signature, is no fact on a
// family that cannot use it, and the curve is unknown.
func TestNISTDeadlineOnlyOnCatalogCurves(t *testing.T) {
	named := map[string]bool{}
	for _, r := range readNISTCatalog(t).Records {
		for i := range r.Status {
			for _, name := range r.Status[i].Parameters.Curve {
				named[catalogCurve(name)] = true
			}
		}
	}
	for _, c := range Curves() {
		for _, name := range []string{"ECDSA", "ECDH", "EC", "MQV", "EdDSA"} {
			f, _, _ := Resolve(name)
			d, ok := NISTDeadline(Asset{Family: f, Curve: c, KeyBits: c.Bits})
			edwards, montgomery := c.Class == Edwards, c.Class == Montgomery
			conflict := name != "EC" && (((name == "EdDSA") != edwards && named[c.Name]) || (montgomery && name != "ECDH"))
			if ok != (named[c.Name] || conflict) || (ok && d.Inferred != conflict) {
				t.Errorf("%s on %s: got %+v, %v", name, c.Name, d, ok)
			}
		}
	}
}

// dated is a deadline in a table; missing is set exactly when it is inferred.
type dated struct {
	status                 Outcome
	deprecated, disallowed int
	missing                []Fact
}

var (
	none     = dated{}
	now2027  = dated{Deprecated, 0, 2027, nil}
	from2028 = dated{Approved, 2028, 2032, nil}
	already  = dated{Disallowed, 0, 0, nil}
)

func inferred(d dated, missing ...Fact) dated { d.missing = missing; return d }

func checkDated(t *testing.T, metadata map[string]string, want dated) {
	t.Helper()
	a, ok := AssetFromMetadata(metadata)
	if !ok {
		t.Fatalf("%v: no asset", metadata)
	}
	d, found := NISTDeadline(a)
	if found != (want.status != "") || d.Status != want.status || d.DeprecatedAfter != want.deprecated ||
		d.DisallowedAfter != want.disallowed || !slices.Equal(d.Missing, want.missing) || d.Inferred != (len(want.missing) > 0) {
		t.Errorf("%v: got %+v, %v; want %+v", metadata, d, found, want)
	}
}

func TestNISTDeadlineFromMetadata(t *testing.T) {
	for _, tt := range []struct {
		name     string
		metadata map[string]string
		want     dated
	}{
		{"P-256", md("algorithmFamily", "ECDSA", "ellipticCurve", "P-256"), now2027},
		{"P-384 key", md("materialAlgorithm", "EC", "materialCurve", "secp384r1"), from2028},
		{"Ed25519", md("algorithmName", "ssh-ed25519"), now2027},
		{"Ed448", md("algorithmName", "Ed448"), from2028},
		{"EC key on Ed25519", md("materialAlgorithm", "EC", "materialCurve", "Ed25519"), now2027},
		{"RSA-2048", md("algorithmFamily", "RSA", "keyLength", "2048"), from2028},
		{"RSA-1024", md("algorithmFamily", "RSA", "keyLength", "1024"), already},
		{"group 14", md("algorithmName", "diffie-hellman-group14-sha256"), from2028},
		{"group 23", md("algorithmFamily", "DH", "algorithmName", "DH23"), already},
		{"DH 1024", md("algorithmFamily", "DH", "keyLength", "1024"), already},

		// Unknown facts: the earliest date that could apply, never "already disallowed".
		{"ECDSA", md("algorithmFamily", "ECDSA"), inferred(now2027, FactCurve)},
		{"ECDH", md("algorithmFamily", "ECDH"), inferred(now2027, FactCurve)},
		{"EC", md("materialAlgorithm", "EC"), inferred(now2027, FactCurve)},
		{"EdDSA", md("algorithmFamily", "EdDSA"), inferred(now2027, FactCurve)},
		{"MQV", md("algorithmName", "ECMQV"), inferred(now2027, FactCurve)},
		{"an unknown curve spelling", md("algorithmFamily", "ECDSA", "ellipticCurve", "my-curve"), inferred(now2027, FactCurve)},
		{"RSA", md("algorithmFamily", "RSA"), inferred(from2028, FactKeyBits)},
		{"a number in an RSA name is no size", md("algorithmName", "RSA-OAEP-256"), inferred(from2028, FactKeyBits)},
		{"DH", md("algorithmFamily", "DH"), inferred(from2028, FactDHGroup, FactKeyBits)},
		{"DH 2048 of unknown parameters", md("algorithmFamily", "DH", "keyLength", "2048"), inferred(from2028, FactDHGroup)},
		{"a 384-bit EC key is not P-256", md("materialAlgorithm", "EC", "materialSize", "384"), inferred(from2028, FactCurve)},
		{"a size no NIST curve has", md("algorithmFamily", "EdDSA", "keyLength", "255"), inferred(now2027, FactCurve)},

		// Known, and not on NIST's page.
		{"X25519", md("algorithmFamily", "ECDH", "algorithmName", "X25519"), none},
		{"X448", md("algorithmName", "X448"), none},
		{"IKE group 31 is X25519", md("algorithmName", "DH31"), none},
		{"ECDSA on secp256k1", md("algorithmFamily", "ECDSA", "ellipticCurve", "secp256k1"), none},
		{"secp256k1", md("algorithmName", "ES256K"), none},
		{"Brainpool key", md("materialAlgorithm", "EC", "materialCurve", "brainpoolP256r1"), none},
		{"SM2", md("algorithmName", "SM2"), none},
		{"X25519 and X448 in one TLS list", md("protocolType", "tls", "algorithmName", "x25519:x448"), none},
		{"hybrid", md("algorithmFamily", "ML-KEM", "algorithmName", "SecP256r1MLKEM768"), none},
		{"hybrid by its classical half", md("algorithmFamily", "ML-KEM", "classicalAlgorithm", "ECDH-P-256"), none},
		{"ML-KEM", md("algorithmName", "ML-KEM-768"), none},
		{"AES", md("algorithmName", "AES-256-GCM"), none},

		// IKE group numbers, lists, and fields that disagree.
		{"IKE group 20 is P-384", md("algorithmName", "DH20"), from2028},
		{"an SSH list with a hybrid", md("algorithmName", "mlkem768x25519-sha256,ecdh-sha2-nistp384"), from2028},
		{"a TLS list with a hybrid", md("protocolType", "tls", "algorithmName", "X25519MLKEM768:X25519"), none},
		{"an SSH list", md("algorithmName", "curve25519-sha256,ecdh-sha2-nistp521,ecdh-sha2-nistp256"), now2027},
		{"two curves of one schedule", md("protocolType", "tls", "algorithmName", "secp384r1:secp521r1"), from2028},
		{"a TLS list with one dated curve", md("protocolType", "tls", "algorithmName", "x25519:secp384r1"), from2028},
		{"fields with one dated curve", md("algorithmFamily", "ECDH", "algorithmName", "X25519", "ellipticCurve", "P-384"), inferred(from2028, FactCurve)},
		{"fields that disagree", md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384", "materialCurve", "P-256"), inferred(now2027, FactCurve)},
		{"a weak group in a list", md("algorithmName", "diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"), already},

		// A certificate's signature algorithm states its own curve only.
		{"certificate signed with Ed448", md("certificateAlgorithm", "Ed448"), from2028},
		{"certificate signed with ECDSA", md("signatureAlgorithm", "ecdsa-with-SHA384", "ellipticCurve", "P-384"), inferred(now2027, FactCurve)},
	} {
		t.Run(tt.name, func(t *testing.T) { checkDated(t, tt.metadata, tt.want) })
	}
}

// Fields that support several dates give the earliest, inferred; a fact the
// fields do state is never lost.
func TestNISTDeadlineOfConflictsAndSchemes(t *testing.T) {
	for _, tt := range []struct {
		name     string
		metadata map[string]string
		want     dated
	}{
		// Curves.
		{"IKE group 19 on P-384", md("algorithmFamily", "ECDH", "algorithmName", "DH19", "ellipticCurve", "P-384"), inferred(now2027, FactCurve)},
		{"two curves in one name", md("algorithmName", "DH19-P384"), inferred(now2027, FactCurve)},
		{"a P-384 key of 256 bits", md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384", "keyLength", "256"), inferred(now2027, FactCurve)},
		{"a P-384 key of 384 bits", md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384", "keyLength", "384"), from2028},
		{"a size no curve has", md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384", "keyLength", "2048"), inferred(from2028, FactKeyBits)},
		{"X25519 of 256 bits", md("algorithmName", "X25519", "keyLength", "256"), none},
		{"secp256k1 on P-256", md("algorithmName", "ES256K", "ellipticCurve", "P-256"), inferred(now2027, FactCurve)},
		{"ECDSA beside X25519", md("algorithmFamily", "ECDSA", "algorithmName", "X25519"), inferred(now2027, FactCurve, FactIdentity)},
		{"X25519 and a placeholder", md("algorithmName", "X25519", "ellipticCurve", "unknown"), none},
		{"Ed448 and N/A", md("algorithmName", "Ed448", "ellipticCurve", "N/A"), from2028},
		{"Ed448 and an unknown curve", md("algorithmName", "Ed448", "ellipticCurve", "my-curve"), inferred(now2027, FactCurve)},

		// A curve never changes the algorithm, nor does a second label.
		{"EdDSA on P-192", md("algorithmFamily", "EdDSA", "ellipticCurve", "P-192"), inferred(now2027, FactCurve)},
		{"EdDSA on P-384", md("algorithmFamily", "EdDSA", "ellipticCurve", "P-384"), inferred(now2027, FactCurve)},
		{"RSA on P-256", md("algorithmName", "SHA256withRSA", "keyLength", "3072", "ellipticCurve", "P-256"), inferred(from2028, FactIdentity)},
		{"DSA label of ECDSA", md("algorithmFamily", "DSA", "algorithmName", "ECDSA"), inferred(already, FactIdentity)},
		{"ECDH label of ML-KEM", md("algorithmFamily", "ECDH", "algorithmName", "ML-KEM-768", "ellipticCurve", "P-384"), inferred(from2028, FactIdentity)},
		{"a curve as the key's algorithm", md("algorithmName", "ECDSA", "materialAlgorithm", "secp384r1"), from2028},

		// Object identifiers.
		{"OID of X25519", md("algorithmFamily", "ECDH", "ellipticCurve", "1.3.101.110"), none},
		{"OID of X448", md("algorithmFamily", "ECDH", "ellipticCurve", "1.3.101.111"), none},
		{"OID of secp256k1", md("algorithmFamily", "ECDSA", "ellipticCurve", "1.3.132.0.10"), none},
		{"OID of P-384", md("algorithmFamily", "ECDSA", "ellipticCurve", "1.3.132.0.34"), from2028},
		{"OID as a URN", md("algorithmFamily", "ECDSA", "ellipticCurve", "urn:oid:1.3.132.0.34"), from2028},
		{"OID as a name", md("algorithmFamily", "ECDSA", "algorithmName", "1.2.840.10045.3.1.7"), now2027},
		{"an unknown OID", md("algorithmFamily", "ECDSA", "ellipticCurve", "1.3.132.0.99"), inferred(now2027, FactCurve)},

		// RSA and DH sizes.
		{"OAEP with SHA-256 and a weak modulus", md("algorithmFamily", "RSA", "algorithmName", "RSA-OAEP-256", "keyLength", "1024"), already},
		{"OAEP with SHA-256", md("algorithmName", "RSA-OAEP-256", "keyLength", "2048"), from2028},
		{"OAEP with SHA-512", md("algorithmName", "RSA-OAEP-512", "keyLength", "2048"), from2028},
		{"RSA sizes that disagree", md("algorithmName", "RSA-1024", "keyLength", "2048"), inferred(already, FactKeyBits)},
		{"RSA sizes of one schedule", md("algorithmName", "RSA-4096", "keyLength", "2048"), inferred(from2028, FactKeyBits)},
		{"a key label states its size", md("algorithmName", "RSA-1024"), already},
		{"group 14 of 1024 bits", md("algorithmName", "DH14", "keyLength", "1024"), inferred(already, FactDHGroup)},
		{"one size for two algorithms", md("algorithmName", "RSA,DH", "keyLength", "3072"), inferred(from2028, FactDHGroup, FactKeyBits)},
		{"one weak size for two algorithms", md("algorithmName", "RSA,DH", "keyLength", "1024"), inferred(already, FactKeyBits)},
		{"DH beside X25519", md("algorithmFamily", "DH", "algorithmName", "X25519"), inferred(from2028, FactDHGroup, FactIdentity, FactKeyBits)},
		{"finite-field DH beside X25519", md("algorithmFamily", "FFDH", "algorithmName", "X25519"), inferred(from2028, FactDHGroup, FactIdentity, FactKeyBits)},
		{"finite-field DH beside P-256", md("algorithmFamily", "FFDH", "algorithmName", "DH19"), inferred(now2027, FactIdentity)},

		// PKCS #1 v1.5: encryption is disallowed, signatures keep their dates.
		{"PKCS #1 encryption", md("algorithmFamily", "RSA", "algorithmName", "RSA/ECB/PKCS1Padding", "operation", "encrypt", "keyLength", "2048"), already},
		{"PKCS #1 key wrapping", md("algorithmFamily", "RSA", "algorithmPadding", "PKCS1v15", "operation", "wrapKey"), already},
		{"RSAES-PKCS1-v1_5", md("algorithmName", "RSAES-PKCS1-v1_5", "keyLength", "4096"), already},
		{"RSA1_5 is the JOSE encryption", md("algorithmName", "RSA1_5"), already},
		{"PKCS #1 signature", md("algorithmFamily", "RSA", "algorithmPadding", "PKCS1v15", "operation", "sign", "keyLength", "2048"), from2028},
		{"RSASSA-PKCS1-v1_5", md("algorithmName", "RSASSA-PKCS1-v1_5", "keyLength", "2048"), from2028},
		{"PKCS #1 with a digest is a signature", md("algorithmName", "RSA-PKCS1-SHA256", "keyLength", "2048"), from2028},
		{"PKCS #1 and a weak size in the name", md("algorithmName", "RSA-PKCS1-1024"), inferred(already, FactKeyBits)},
		{"PKCS #1 of unknown use", md("algorithmFamily", "RSA", "algorithmName", "RSA/ECB/PKCS1Padding", "keyLength", "2048"), inferred(from2028, FactOperation)},
		{"PKCS #1 as public-key encryption", md("algorithmName", "RSA/ECB/PKCS1Padding", "algorithmPrimitive", "pke", "keyLength", "2048"), inferred(from2028, FactOperation)},
		{"PKCS #1 of unknown use and size", md("algorithmName", "RSA-PKCS1-v1.5"), inferred(from2028, FactKeyBits, FactOperation)},
		{"PKCS #1 of unknown use, weak modulus", md("algorithmName", "RSA/ECB/PKCS1Padding", "keyLength", "1024"), already},
		{"PKCS #1 of two uses", md("algorithmName", "RSA/ECB/PKCS1Padding", "operation", "encrypt", "algorithmPrimitive", "signature", "keyLength", "2048"), inferred(already, FactOperation)},
		{"OAEP encryption", md("algorithmFamily", "RSA", "algorithmName", "PKCS1_OAEP", "operation", "encrypt", "keyLength", "2048"), from2028},
		{"encryption of unknown scheme", md("algorithmFamily", "RSA", "operation", "encrypt", "keyLength", "2048"), from2028},

		// MQV over a finite field is not ECMQV.
		{"MQV on ffdhe3072", md("algorithmName", "MQV-ffdhe3072"), from2028},
		{"MQV of 2048 bits", md("algorithmName", "MQV", "keyLength", "2048"), inferred(from2028, FactDHGroup)},
		{"MQV of 1024 bits", md("algorithmName", "MQV", "keyLength", "1024"), inferred(already, FactDHGroup)},
		{"MQV of 256 bits", md("algorithmName", "MQV", "keyLength", "256"), inferred(now2027, FactCurve)},
		{"ECMQV of 2048 bits", md("algorithmName", "ECMQV", "keyLength", "2048"), inferred(now2027, FactCurve, FactKeyBits)},
		{"MQV on Brainpool", md("algorithmName", "MQV", "ellipticCurve", "brainpoolP256r1"), none},

		// A hybrid has no date, and neither has the label of its classical half.
		{"ECDH label of X25519MLKEM768", md("algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768"), none},
		{"ECDH label of SecP256r1MLKEM768", md("algorithmFamily", "ECDH", "algorithmName", "SecP256r1MLKEM768"), none},
		{"the same with the hybrid's curve", md("algorithmFamily", "ECDH", "algorithmName", "SecP256r1MLKEM768", "ellipticCurve", "P-256"), none},
		{"the same in TLS", md("protocolType", "tls", "algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768"), none},
		{"ECDSA label of a signature hybrid", md("algorithmFamily", "ECDSA", "algorithmName", "MLDSA65-ECDSA-P256"), none},
		{"a fallback group beside a hybrid", md("algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768,ecdh-sha2-nistp384"), from2028},
		{"the same in a TLS list", md("protocolType", "tls", "algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768:secp384r1"), from2028},
		{"a fallback of unknown curve", md("algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768,ECDH"), inferred(now2027, FactCurve)},
		{"a signature beside a KEM hybrid", md("algorithmFamily", "ECDSA", "algorithmName", "X25519MLKEM768"), inferred(now2027, FactCurve)},
	} {
		t.Run(tt.name, func(t *testing.T) { checkDated(t, tt.metadata, tt.want) })
	}
}

// keyLengthCapture holds the source text of the argument that sets a key's
// size. It counts only as 1024 bits or more of a finding that is RSA alone.
func TestNISTDeadlineOfCapturedSizes(t *testing.T) {
	captured := func(text string, more ...string) map[string]string {
		m := md("algorithmName", "RSA", "algorithmPrimitive", "pke", "operation", "keygen", "keyLengthCapture", text)
		maps.Copy(m, md(more...))
		return m
	}
	unknown := inferred(from2028, FactKeyBits)
	for _, tt := range []struct {
		name     string
		metadata map[string]string
		want     dated
	}{
		{"1024", captured("1024"), already},
		{"2048", captured("2048"), from2028},
		{"3072", captured("3072"), from2028},
		{"no operation", captured("1024", "operation", ""), already},
		{"a PSS key", captured("1024", "algorithmFamily", "RSASSA-PSS", "algorithmName", "RSA-PSS", "algorithmPrimitive", "signature"), already},
		{"the same parameter set", captured("1024", "algorithmParameterSetIdentifier", "1024"), already},
		{"a private key", captured("1024", "materialType", "private-key"), already},

		// Anything but a plain number of bits says nothing.
		{"a variable", captured("bits"), unknown},
		{"a product", captured("2 * 1024"), unknown},
		{"an unresolved capture", captured("$BITS"), unknown},
		{"a list", captured("1024,2048"), unknown},
		{"a leading zero", captured("01024"), unknown},
		{"a sign", captured("+1024"), unknown},
		{"a space", captured("1024 "), unknown},
		{"the bytes of a 2048-bit key", captured("256"), unknown},
		{"the bytes of a 4096-bit key", captured("512"), unknown},
		{"below 1024", captured("1016"), unknown},
		{"1023", captured("1023"), unknown},
		{"2049", captured("2049"), unknown},
		{"a variable beside a size", captured("bits", "keyLength", "1024"), already},

		// Two sizes that disagree: the earliest date, inferred.
		{"the same size twice", captured("2048", "keyLength", "2048"), from2028},
		{"a smaller keyLength", captured("2048", "keyLength", "1024"), inferred(already, FactKeyBits)},
		{"a larger keyLength", captured("1024", "keyLength", "2048"), inferred(already, FactKeyBits)},
		{"two sizes of one schedule", captured("3072", "keyLength", "2048"), unknown},
		{"another materialSize", captured("1024", "materialSize", "4096"), inferred(already, FactKeyBits)},
		{"another size in the name", captured("1024", "algorithmName", "RSA-2048"), inferred(already, FactKeyBits)},
	} {
		t.Run(tt.name, func(t *testing.T) { checkDated(t, tt.metadata, tt.want) })
	}
}

// On anything but a finding that is RSA alone, the captured number changes nothing.
func TestCapturedSizeOfOtherFindings(t *testing.T) {
	for _, tt := range []struct {
		size     string
		metadata map[string]string
	}{
		{"384", md("algorithmName", "ECDSA", "algorithmPrimitive", "signature")},
		{"521", md("algorithmName", "ECDH", "algorithmPrimitive", "key-agree")},
		{"1024", md("algorithmName", "DH", "algorithmPrimitive", "pke")},
		{"2048", md("algorithmName", "DSA", "algorithmPrimitive", "signature")},
		{"512", md("algorithmFamily", "RSA", "algorithmName", "SHA512", "algorithmPrimitive", "hash")},
		{"1024", md("algorithmFamily", "RSA", "algorithmName", "SHA512", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmFamily", "RSA", "algorithmPrimitive", "hash")},
		{"1024", md("algorithmFamily", "RSA")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "operation", "digest")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "signature", "materialType", "signature")},
		{"1024", md("algorithmFamily", "RSA", "algorithmName", "RSA+ML-KEM-1024", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmName", "RSA/EC", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmName", "RSA/ECDSA", "algorithmPrimitive", "signature")},
		{"1024", md("algorithmName", "RSA,DH", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmName", "RSA-FOO", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmFamily", "RSA", "materialAlgorithm", "AES", "algorithmPrimitive", "pke")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "ellipticCurve", "P-256")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "classicalAlgorithm", "X25519")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "algorithmParameterSetIdentifier", "ffdhe2048")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "algorithmParameterSetIdentifier", "2048")},
		{"1024", md("signatureAlgorithm", "RSA", "algorithmPrimitive", "signature")},
		{"1024", md("algorithmName", "RSA", "algorithmPrimitive", "pke", "signatureAlgorithm", "RSA")},
		{"1024", md("protocolType", "tls", "algorithmName", "RSA", "algorithmPrimitive", "pke", "protocolCipherSuites", "ECDHE-RSA-AES128-GCM-SHA256")},
	} {
		with := maps.Clone(tt.metadata)
		with["keyLengthCapture"] = tt.size
		a, _ := AssetFromMetadata(tt.metadata)
		b, _ := AssetFromMetadata(with)
		if got, want := DeadlinesOf(b), DeadlinesOf(a); !reflect.DeepEqual(got, want) {
			t.Errorf("%v: got %+v, want %+v", with, got, want)
		}
		if len(a.Parts) != len(b.Parts) {
			t.Errorf("%v: %d parts, want %d", with, len(b.Parts), len(a.Parts))
			continue
		}
		for i := range a.Parts {
			if got, want := DeadlinesOf(b.Parts[i]), DeadlinesOf(a.Parts[i]); !reflect.DeepEqual(got, want) {
				t.Errorf("%v: part %s: got %+v, want %+v", with, a.Parts[i].Family.Name, got, want)
			}
		}
	}
}

// Producer metadata, field for field, with dates read off NIST's page by hand.
func TestNISTDeadlineOfProducerMetadata(t *testing.T) {
	cnsa := 2030
	for _, tt := range []struct {
		name     string
		metadata map[string]string
		want     dated
		year     int // MigrationPriority's
	}{
		// A curve the page does not name, in a field, a name or a parameter set.
		{"ECDH on secp256k1", md("algorithmFamily", "ECDH", "algorithmName", "ECDH-secp256k1", "ellipticCurve", "secg/secp256k1"), none, cnsa},
		{"the name alone", md("algorithmName", "ECDH-secp256k1"), none, cnsa},
		{"Brainpool signature", md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-brainpoolP384r1", "ellipticCurve", "brainpool/brainpoolP384r1", "keyLength", "384"), none, cnsa},
		{"a curve outside the registry", md("algorithmName", "EC", "ellipticCurve", "anssi/FRP256v1"), none, cnsa},
		{"an unknown word is no curve", md("algorithmName", "EC", "ellipticCurve", "foo/bar"), inferred(now2027, FactCurve), 2027},
		{"Ed521", md("algorithmFamily", "EdDSA", "algorithmName", "Ed521", "algorithmParameterSetIdentifier", "Ed521"), none, cnsa},
		{"EdDSA on a pairing curve", md("algorithmFamily", "EdDSA", "ellipticCurve", "bls/BLS12-381"), none, cnsa},
		{"no size brings a date back", md("algorithmName", "X25519", "keyLength", "384"), none, cnsa},

		// Only the size of a key says anything about its curve.
		{"a nonce", md("materialType", "nonce", "materialSize", "192", "materialAlgorithm", "ECDH"), inferred(now2027, FactCurve), 2027},
		{"a signature", md("materialType", "signature", "materialSize", "384", "materialAlgorithm", "ECDSA"), inferred(now2027, FactCurve), 2027},
		{"a private key", md("materialType", "private-key", "materialSize", "384", "materialAlgorithm", "ECDSA"), inferred(from2028, FactCurve), 2028},
		{"a nonce beside a named curve", md("materialType", "nonce", "materialSize", "192", "materialAlgorithm", "crypto_box-XSalsa20Poly1305"), none, cnsa},
		{"Ed448 by its encoding", md("algorithmName", "Ed448", "keyLength", "456"), from2028, 2028},

		// X9.31 and ISO 9796 signatures.
		{"X9.31", md("algorithmFamily", "RSA", "algorithmName", "RSA-X9.31-SHA-256", "operation", "sign"), already, cnsa},
		{"X9.31 of a strong key", md("algorithmName", "RSA-X9.31", "algorithmPrimitive", "signature", "keyLength", "3072"), already, cnsa},
		{"X9.31 by its padding", md("algorithmFamily", "RSA", "algorithmPadding", "x931", "operation", "sign", "keyLength", "2048"), already, cnsa},
		{"ISO 9796", md("algorithmFamily", "RSA", "algorithmName", "RSA-ISO9796-2-SHA-256", "keyLength", "2048"), none, cnsa},

		// PKCS #1 v1.5 with any digest is a signature.
		{"MD5", md("algorithmFamily", "RSA", "algorithmName", "RSA-PKCS1-MD5", "padding", "PKCS1v15", "keyLength", "2048"), from2028, 2028},
		{"RIPEMD-160", md("algorithmFamily", "RSA", "algorithmName", "RSA-PKCS1-RIPEMD160", "padding", "PKCS1v15", "keyLength", "2048"), from2028, 2028},

		// A word for elliptic curves is a key, or about the algorithm beside it.
		{"EC key", md("materialAlgorithm", "EC"), inferred(now2027, FactCurve), 2027},
		{"EC-ElGamal", md("algorithmFamily", "ElGamal", "algorithmName", "EC-ElGamal"), none, cnsa},
		{"EC-ElGamal on P-256", md("algorithmName", "EC-ElGamal", "ellipticCurve", "P-256"), none, cnsa},
		{"EC-Schnorr", md("algorithmName", "EC-Schnorr", "operation", "sign"), none, cnsa},
		{"ECIES", md("algorithmFamily", "ECIES", "algorithmName", "ECC"), none, 0},
		{"hash to curve", md("algorithmName", "hash-to-curve", "ellipticCurve", "P-256"), none, cnsa},
		{"EC label of ECDSA", md("materialAlgorithm", "EC", "algorithmName", "ECDSA-P384"), from2028, 2028},
		{"EC family of ECDH", md("algorithmFamily", "EC", "algorithmName", "ecdh-sha2-nistp384"), from2028, 2028},
		{"RSA or EC", md("algorithmName", "RSA/EC"), inferred(now2027, FactCurve), 2027},

		// A key label states its size, a longer name does not.
		{"RSA-2048 key", md("materialAlgorithm", "RSA-2048"), from2028, 2028},
		{"RSA family and RSA-3072", md("algorithmFamily", "RSA", "algorithmName", "RSA-3072"), from2028, 2028},
		{"a number in a longer name", md("algorithmName", "RSA-OAEP-3072"), inferred(from2028, FactKeyBits), 2028},
		{"RSA-512 may be a digest's", md("algorithmName", "RSA-512"), inferred(from2028, FactKeyBits), 2028},

		// The specific name wins over the family it is filed under.
		{"SM2 under ECDSA", md("algorithmFamily", "ECDSA", "algorithmName", "SM2"), none, cnsa},
		{"GOST under ECDSA", md("algorithmFamily", "ECDSA", "algorithmName", "ECGOST3410-2012"), none, cnsa},
		{"GOST under DSA", md("algorithmFamily", "DSA", "algorithmName", "GOST3410"), none, cnsa},

		// A parameter set names a curve or a group, and its number nothing.
		{"a named group", md("algorithmFamily", "FFDH", "algorithmName", "DH", "algorithmParameterSetIdentifier", "modp3072"), from2028, 2028},
		{"a weak named group", md("algorithmFamily", "FFDH", "algorithmName", "DH", "algorithmParameterSetIdentifier", "modp1024"), already, cnsa},
		{"a number is no group", md("algorithmFamily", "FFDH", "algorithmParameterSetIdentifier", "1024"), inferred(from2028, FactDHGroup, FactKeyBits), 2028},
		{"a named curve", md("algorithmFamily", "ECDSA", "algorithmParameterSetIdentifier", "secp384r1"), from2028, 2028},
		{"another spelling", md("algorithmFamily", "ECDSA", "algorithmParameterSetIdentifier", "NIST192p"), already, cnsa},
		{"a digest size is no curve", md("algorithmFamily", "ECDSA", "algorithmName", "ECDSA-SHA384", "algorithmParameterSetIdentifier", "384"), inferred(now2027, FactCurve), 2027},

		{"a size beside a digest", md("algorithmName", "ECDSA-SHA384", "keyLength", "384"), inferred(from2028, FactCurve), 2028},

		// Facts from the less common fields.
		{"the padding field", md("algorithmFamily", "RSA", "padding", "PKCS1v15", "operation", "encrypt", "keyLength", "2048"), already, cnsa},
		{"key wrapping as the primitive", md("algorithmName", "RSA-PKCS1v15", "algorithmPrimitive", "key-wrap"), already, cnsa},
		{"a KEM as the primitive", md("algorithmName", "RSA-PKCS1v15", "algorithmPrimitive", "kem"), already, cnsa},
		{"OAEP with a PKCS #1 padding", md("algorithmFamily", "RSAES-OAEP", "algorithmPadding", "PKCS1v15", "operation", "encrypt"), inferred(already, FactOperation), cnsa},
		{"ChaCha20 never spells its size", md("protocolType", "tls", "protocolCipherSuites", "ECDHE-ECDSA-CHACHA20-POLY1305", "keyLength", "256"), inferred(now2027, FactCurve), 2027},

		// A more specific name than a family NIST does not date.
		{"ECIES over ECDH on P-256", md("algorithmFamily", "ECIES", "algorithmName", "ECDH-P256"), inferred(now2027, FactIdentity), 2027},
		{"an RSA key for ISO 9796", md("materialAlgorithm", "RSA-2048", "algorithmName", "RSA-ISO9796-2"), none, cnsa},
		{"the same in the other order", md("algorithmFamily", "RSA-ISO9796-2", "algorithmName", "RSA-2048"), none, cnsa},

		{"a name no reader can split", md("algorithmName", "ecdh-sha2-nistp384\u200bdiffie-hellman-group1-sha1"), inferred(now2027, FactCurve), 2027},

		// A list counts a repeated algorithm once.
		{"RSA twice", md("algorithmName", "RSA-PSS,RSA-OAEP", "keyLength", "3072"), from2028, 2028},
		// A hybrid has no date, and an exchange listed beside it keeps its own. The
		// finding of a hybrid has no priority year.
		{"a hybrid and the curve of its half", md("algorithmFamily", "ECDH", "algorithmName", "X25519MLKEM768", "ellipticCurve", "X25519"), none, cnsa},
		{"a hybrid beside ECDH", md("materialAlgorithm", "X25519MLKEM768", "algorithmName", "ECDH"), inferred(now2027, FactCurve), 0},
		{"a hybrid beside another group", md("algorithmFamily", "secp384r1", "algorithmName", "X25519MLKEM768"), from2028, 2028},
	} {
		t.Run(tt.name, func(t *testing.T) {
			checkDated(t, tt.metadata, tt.want)
			if got := shapeDatesOf(tt.metadata); got.PriorityYear != tt.year || got.AlreadyDisallowed != (tt.want.status == Disallowed) {
				t.Errorf("%v: priority year %d, already disallowed %v; want year %d", tt.metadata, got.PriorityYear, got.AlreadyDisallowed, tt.year)
			}
		})
	}
}

// Each IKE group number has the dates of its group, also under a DH label.
func TestNISTDeadlineOfIKEGroups(t *testing.T) {
	for name, want := range map[string]dated{
		"DH1": already, "DH2": already, "DH5": already,
		"DH14": from2028, "DH15": from2028, "DH16": from2028, "DH17": from2028, "DH18": from2028,
		"DH19": now2027, "DH20": from2028, "DH21": from2028,
		"DH22": already, "DH23": already, "DH24": already,
		"DH25": already, "DH26": now2027, // P-192, P-224
		"DH27": none, "DH28": none, "DH29": none, "DH30": none, // Brainpool
		"DH31": none, "DH32": none, // Curve25519, Curve448
	} {
		checkDated(t, md("algorithmName", name), want)
		checkDated(t, md("algorithmFamily", "DH", "algorithmName", name), want)
	}
}

// A TLS finding has the soonest date of the entries in use, in any order and field.
func TestNISTDeadlineOfTLSEntries(t *testing.T) {
	for _, tt := range []struct {
		entries []string
		want    dated
	}{
		{[]string{"X25519"}, none},
		{[]string{"secp384r1"}, from2028},
		{[]string{"X25519", "Ed448", "Ed25519"}, now2027},
		{[]string{"Ed448", "Ed25519"}, now2027},
		{[]string{"X25519", "secp384r1", "secp256r1"}, now2027},
		{[]string{"secp384r1", "sect409r1"}, dated{Deprecated, 0, 2032, nil}},
		{[]string{"ffdhe2048", "X448", "X25519MLKEM768"}, from2028},
		{[]string{"X25519", "!secp256r1"}, none},
		{[]string{"X25519", "-secp256r1"}, none},
		{[]string{"Ed448", "!Ed25519"}, from2028},
		{[]string{"X25519", "Ed448", "!secp256r1", "-Ed25519"}, from2028},
	} {
		permute(tt.entries, func(order []string) {
			for _, field := range []string{"algorithmName", "protocolCipherSuites"} {
				checkDated(t, md("protocolType", "tls", field, strings.Join(order, ":")), tt.want)
			}
			for i := 1; i < len(order); i++ {
				checkDated(t, md("protocolType", "tls", "algorithmName", strings.Join(order[:i], ":"),
					"protocolCipherSuites", strings.Join(order[i:], ":")), tt.want)
			}
		})
	}
	// The finding's curve is its key exchange's; a small size is its cipher's.
	suite := "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	checkDated(t, md("protocolType", "tls", "protocolCipherSuites", suite, "ellipticCurve", "P-384", "keyLength", "256"), from2028)
	checkDated(t, md("protocolType", "tls", "protocolCipherSuites", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ellipticCurve", "P-384"), inferred(now2027, FactCurve))
}

// A suite states which algorithm each fact is about, and the scheme of its RSA.
func TestNISTDeadlineOfTLSFacts(t *testing.T) {
	const ecdheRSA = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	for _, tt := range []struct {
		metadata map[string]string
		want     dated
	}{
		// A size is its curve's, its key's or its cipher's.
		{md("algorithmName", ecdheRSA, "ellipticCurve", "P-521", "keyLength", "521"), from2028},
		{md("algorithmName", ecdheRSA, "ellipticCurve", "P-384", "keyLength", "1024"), already},
		{md("algorithmName", ecdheRSA, "ellipticCurve", "P-384", "keyLength", "128"), from2028},
		{md("materialAlgorithm", "EC", "materialSize", "384"), inferred(from2028, FactCurve)},
		{md("algorithmFamily", "ECDH", "ellipticCurve", "P-384", "keyLength", "256"), inferred(now2027, FactCurve)},

		// A selector beside a hybrid is a fallback, not the hybrid's label.
		{md("algorithmName", "X25519MLKEM768", "protocolCipherSuites", "ECDH"), inferred(now2027, FactCurve)},
		{md("algorithmName", "X25519MLKEM768", "protocolCipherSuites", "secp384r1"), from2028},

		// RSA that only authenticates is a signature.
		{md("protocolCipherSuites", ecdheRSA, "ellipticCurve", "P-384", "keyLength", "2048"), from2028},
		{md("protocolCipherSuites", "ECDHE-RSA-AES256-GCM-SHA384", "ellipticCurve", "P-384", "keyLength", "3072"), from2028},
		{md("protocolCipherSuites", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"), inferred(from2028, FactDHGroup, FactKeyBits)},
		{md("protocolCipherSuites", "DHE-RSA-AES128-SHA", "keyLength", "2048"), inferred(from2028, FactDHGroup, FactKeyBits)},
		{md("protocolCipherSuites", "aRSA"), inferred(from2028, FactKeyBits)},
		{md("protocolCipherSuites", "ECDHE-RSA-AES128-GCM-SHA256:!AES128-SHA", "ellipticCurve", "P-384"), from2028},
	} {
		tt.metadata["protocolType"] = "tls"
		checkDated(t, tt.metadata, tt.want)
	}
}

// RSA key exchange in TLS is RSAES-PKCS1-v1_5 (RFC 5246 Sec. 7.4.7.1), which
// NIST disallows already, whatever the size of the key.
func TestNISTDeadlineOfStaticRSASuites(t *testing.T) {
	for _, suite := range []string{
		"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_RSA_WITH_NULL_SHA256", "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
		"AES128-SHA", "AES256-GCM-SHA384", "DES-CBC3-SHA", "RSA-PSK-AES128-CBC-SHA",
	} {
		for _, size := range []string{"", "128", "1024", "2048", "3072", "4096"} {
			for _, field := range []string{"algorithmName", "protocolCipherSuites"} {
				m := md("protocolType", "tls", field, suite, "keyLength", size)
				checkDated(t, m, already)
				a, _ := AssetFromMetadata(m)
				p, _ := MigrationPriority(Finding{Status: Vulnerable, Family: a.Family.Name, Asset: &a}, Migration{}, ReachabilityConfigured)
				if !p.AlreadyDisallowed || p.DeadlineInferred || p.DeadlineYear != 2030 {
					t.Errorf("%v: priority %+v", m, p)
				}
			}
		}
	}
	checkDated(t, md("protocolType", "tls", "protocolCipherSuites", "kRSA"), already)
	checkDated(t, md("protocolType", "tls", "protocolCipherSuites", "AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256"), already)
}

// The use decides the dates of PKCS #1 v1.5, in every word producers have for it.
func TestNISTDeadlineOfPKCS1Operations(t *testing.T) {
	for operation, want := range map[string]dated{
		"encrypt": already, "decrypt": already, "encapsulate": already, "decapsulate": already,
		"wrap": already, "unwrapKey": already, "encipher": already, "decipher": already, "keyTransport": already,
		"sign": from2028, "verify": from2028, "": inferred(from2028, FactOperation), "generate": inferred(from2028, FactOperation),
	} {
		checkDated(t, md("algorithmName", "RSA/ECB/PKCS1Padding", "keyLength", "2048", "operation", operation), want)
		checkDated(t, md("algorithmFamily", "RSA", "algorithmPadding", "PKCS1v15", "keyLength", "2048", "operation", operation), want)
	}
}

func permute(s []string, do func([]string)) {
	var walk func(int)
	walk = func(i int) {
		if i == len(s) {
			do(s)
			return
		}
		for j := i; j < len(s); j++ {
			s[i], s[j] = s[j], s[i]
			walk(i + 1)
			s[i], s[j] = s[j], s[i]
		}
	}
	walk(0)
}

// standardOIDs are identifiers by the standards, not by the table: SEC 2, RFC
// 5480, RFC 5639 and RFC 8410.
var standardOIDs = map[string]string{
	"1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.7": "P-256",
	"1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
	"1.3.132.0.1": "K-163", "1.3.132.0.15": "B-163", "1.3.132.0.26": "K-233", "1.3.132.0.27": "B-233",
	"1.3.132.0.16": "K-283", "1.3.132.0.17": "B-283", "1.3.132.0.36": "K-409", "1.3.132.0.37": "B-409",
	"1.3.132.0.38": "K-571", "1.3.132.0.39": "B-571", "1.3.132.0.10": "secp256k1",
	"1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
}

// Every curve identifier names a registry curve, once.
func TestCurveOIDs(t *testing.T) {
	seen := map[string]string{}
	for oid, name := range curveOIDs {
		if c, ok := ResolveCurve(name); !ok || c.Name != name || seen[name] != "" {
			t.Errorf("%s: %s is no registry name or is also %s", oid, name, seen[name])
		}
		seen[name] = oid
	}
	for oid, name := range standardOIDs {
		if c, _ := ResolveCurve(name); curveOIDs[oid] != c.Name || c.Name == "" {
			t.Errorf("%s: got %s, want %s", oid, curveOIDs[oid], c.Name)
		}
	}
	checkDated(t, md("algorithmFamily", "ECDSA", "ellipticCurve", "urn:oid:1.3.132.0.39"), dated{Deprecated, 0, 2032, nil})
	checkDated(t, md("algorithmFamily", "ECDSA", "ellipticCurve", "urn:oid:1.3.132.0.15"), already)
}

// An asset whose caller sets a fact is dated by that fact.
func TestNISTDeadlineOfAChangedAsset(t *testing.T) {
	a, _ := AssetFromMetadata(md("algorithmFamily", "ECDSA"))
	a.Curve, _ = ResolveCurve("P-384")
	if d, ok := NISTDeadline(a); !ok || d.Inferred || d.DisallowedAfter != 2032 {
		t.Errorf("got %+v, %v", d, ok)
	}
	parts := Asset{Family: a.Family, Curve: a.Curve, Parts: []Asset{{Family: a.Family}}}
	if d, _ := NISTDeadline(parts); !d.Inferred || d.DisallowedAfter != 2027 {
		t.Errorf("parts: got %+v", d)
	}
	dsa, _ := AssetFromMetadata(md("algorithmName", "DSA"))
	for _, m := range []map[string]string{
		md("protocolType", "tls", "algorithmName", "X25519:Ed448"), md("algorithmName", "RSA-PSS,Ed448"),
	} {
		a, _ := AssetFromMetadata(m)
		if len(a.Parts) == 0 {
			t.Fatalf("%v: no parts", m)
		}
		a.Parts[0] = dsa
		if d, _ := NISTDeadline(a); d.Status != Disallowed {
			t.Errorf("%v with a DSA part: got %+v", m, d)
		}
	}
}

// Facts that are not the algorithm's leave a hand-built asset's date inferred.
func TestNISTDeadlineOfAHandBuiltAsset(t *testing.T) {
	family := func(name string) Family { f, _, _ := Resolve(name); return f }
	p384, _ := ResolveCurve("P-384")
	group, _ := ResolveDHGroup("ffdhe3072")
	for _, tt := range []struct {
		asset Asset
		want  dated
	}{
		{Asset{Family: family("ECDSA"), Curve: p384, KeyBits: 384}, from2028},
		{Asset{Family: family("ECDSA"), Curve: p384, DHGroup: group}, inferred(from2028, FactIdentity)},
		{Asset{Family: family("RSA"), Curve: p384, KeyBits: 3072}, inferred(from2028, FactIdentity)},
		{Asset{Family: family("RSA"), DHGroup: group, KeyBits: 3072}, inferred(from2028, FactIdentity)},
		{Asset{Family: family("EdDSA"), Curve: p384}, inferred(now2027, FactCurve)},
		{Asset{Family: family("MQV"), DHGroup: group, KeyBits: 3072}, from2028},
		{Asset{Family: family("DH"), DHGroup: group, KeyBits: 1024}, inferred(already, FactDHGroup)},
	} {
		d, _ := NISTDeadline(tt.asset)
		if got := (dated{d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Missing}); !got.same(&tt.want) || !slices.Equal(got.missing, tt.want.missing) {
			t.Errorf("%+v: got %+v, want %+v", tt.asset, got, tt.want)
		}
	}
}

// The facts only NIST's new profile reads leave the older verdicts alone.
func TestAnUnrelatedGroupKeepsTheOlderVerdicts(t *testing.T) {
	group, _ := ResolveDHGroup("ffdhe2048")
	for _, name := range []string{"MQV", "ECDSA"} {
		f, _, _ := Resolve(name)
		got := map[string]Outcome{}
		for _, v := range Assess(Asset{Family: f, DHGroup: group, KeyBits: 2048}) {
			got[v.Profile] = v.Outcome
		}
		profiles := []string{"nist-ir-8547", "nist-sp800-131a-r3"}
		if name == "ECDSA" {
			profiles = append(profiles, "nsa-pp-26-4956", "cnsa-1.0")
		}
		for _, id := range profiles {
			if got[id] != Unverified {
				t.Errorf("%s on %s: %s is %q", name, group.Name, id, got[id])
			}
		}
	}
}

// The superseded family dates never come back through an asset, and the CNSA
// 2.0 date is the family's.
func TestDeadlinesOf(t *testing.T) {
	for _, tt := range []struct {
		metadata map[string]string
		want     []string
		year     int // of the first
	}{
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-256"), []string{SourceNISTTransitions, SourceCNSA2}, 2027},
		{md("algorithmFamily", "RSA"), []string{SourceNISTTransitions, SourceCNSA2}, 2028},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-192"), []string{SourceNISTTransitions, SourceCNSA2}, 0},
		{md("algorithmName", "K-409", "algorithmFamily", "ECDH"), []string{SourceCNSA2, SourceNISTTransitions}, 2030},
		{md("algorithmName", "X25519"), []string{SourceCNSA2}, 2030},
		{md("algorithmName", "brainpoolP256r1"), nil, 0},
		{md("algorithmName", "ML-KEM-768"), nil, 0},
	} {
		a, _ := AssetFromMetadata(tt.metadata)
		ds := DeadlinesOf(a)
		var got []string
		for _, d := range ds {
			got = append(got, d.Source)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%v: sources %v, want %v", tt.metadata, got, tt.want)
			continue
		}
		if len(ds) > 0 {
			if year, _ := ds[0].EarliestYear(); year != tt.year {
				t.Errorf("%v: first year %d, want %d", tt.metadata, year, tt.year)
			}
		}
	}
}

func TestMigrationPriorityDatesTheFindingsOwnParameters(t *testing.T) {
	for _, tt := range []struct {
		metadata             map[string]string
		year                 int
		inferred, disallowed bool
	}{
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-256"), 2027, false, false},
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-384"), 2028, false, false},
		{md("algorithmFamily", "ECDSA"), 2027, true, false},
		{md("algorithmFamily", "RSA"), 2028, true, false},
		{md("algorithmFamily", "ECDH", "algorithmName", "X25519"), 2030, false, false}, // CNSA 2.0
		{md("algorithmFamily", "ECDSA", "ellipticCurve", "P-192"), 2030, false, true},
		{md("algorithmName", "brainpoolP256r1"), 0, false, false},
	} {
		a, _ := AssetFromMetadata(tt.metadata)
		p, _ := MigrationPriority(Finding{Status: Vulnerable, Family: a.Family.Name, Asset: &a}, Migration{}, ReachabilityReachable)
		if p.DeadlineYear != tt.year || p.DeadlineInferred != tt.inferred || p.AlreadyDisallowed != tt.disallowed {
			t.Errorf("%v: got %+v, want %+v", tt.metadata, p, tt)
		}
		without, _ := MigrationPriority(Finding{Status: Vulnerable, Family: a.Family.Name}, Migration{}, ReachabilityReachable)
		if p.Level != without.Level || p.Rule != without.Rule {
			t.Errorf("%v: the asset changed the level: %s %s, want %s %s", tt.metadata, p.Level, p.Rule, without.Level, without.Rule)
		}
	}
	gone, soon := Priority{Level: PriorityLevelP1, DeadlineYear: 2030, AlreadyDisallowed: true}, Priority{Level: PriorityLevelP1, DeadlineYear: 2027}
	if gone.Compare(soon) >= 0 {
		t.Error("an already disallowed algorithm sorts after one with a deadline")
	}
}

// Consumers convert Deadline to a struct of their own, which a new field breaks.
func TestDeadlineKeepsItsFields(t *testing.T) {
	type consumer struct {
		Source                                      string
		DeprecatedAfter, DisallowedAfter, MigrateBy int
		Citation                                    string
	}
	if c := consumer(Deadline{Source: "s", MigrateBy: 1}); c.Source != "s" || c.MigrateBy != 1 {
		t.Errorf("converted %+v", c)
	}
}

// A caller that changes a returned deadline must not change the profile.
func TestAssetDeadlineDoesNotShareTheProfile(t *testing.T) {
	f, _, _ := Resolve("ECDSA")
	d, _ := NISTDeadline(Asset{Family: f})
	d.Missing[0] = "changed"
	if again, _ := NISTDeadline(Asset{Family: f}); again.Missing[0] != FactCurve {
		t.Errorf("Missing is shared: %v", again.Missing)
	}
}
