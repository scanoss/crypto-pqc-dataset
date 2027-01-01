// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"encoding/json"
	"maps"
	"os"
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
	"ffdh": {"DH"}, "dsa": {"DSA"},
	"rsa-kas": {"RSA"}, "rsa-oaep": {"RSA"}, "rsassa-pkcs1-v1_5": {"RSA"}, "rsassa-pss": {"RSA"},
}

// nistNotEncoded are the records no family can carry: they depend on the
// scheme or on conformance to a standard, not on a curve or key size.
var nistNotEncoded = map[string]bool{
	"ffmqv": true, "rsa-x9-31": true,
	"ffc-ka-nonconforming": true, "ecc-ka-nonconforming": true, "rsa-ke-nonconforming": true,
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

// Every date the package gives for new use is the one in NIST's catalog.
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
			want := s.want(t)
			for _, name := range nistFamilies[r.ID] {
				f, _, _ := Resolve(name)
				for _, a := range s.assets(t, f) {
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
		"ecdsa": 30, "ecdh": 30, "ecmqv": 15, "eddsa": 4, "ffdh": 16, "dsa": 1,
		"rsa-kas": 5, "rsa-oaep": 5, "rsassa-pkcs1-v1_5": 5, "rsassa-pss": 5,
	}; !maps.Equal(checked, want) {
		t.Errorf("cases checked %v, want %v", checked, want)
	}
}

// A curve the catalog does not name has no NIST date, whatever its family.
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
			if d, ok := NISTDeadline(Asset{Family: f, Curve: c, KeyBits: c.Bits}); ok && !named[c.Name] {
				t.Errorf("%s on %s, which NIST does not name, has %+v", name, c.Name, d)
			}
		}
	}
}

func TestNISTDeadlineFromMetadata(t *testing.T) {
	type want struct {
		status                 Outcome
		deprecated, disallowed int
		missing                []Fact // set exactly when the date is inferred
	}
	none := want{}
	now2027 := want{Deprecated, 0, 2027, nil}
	from2028 := want{Approved, 2028, 2032, nil}
	already := want{Disallowed, 0, 0, nil}
	inferred := func(w want, missing ...Fact) want { w.missing = missing; return w }
	for _, tt := range []struct {
		name     string
		metadata map[string]string
		want     want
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
		t.Run(tt.name, func(t *testing.T) {
			a, ok := AssetFromMetadata(tt.metadata)
			if !ok {
				t.Fatal("no asset")
			}
			d, dated := NISTDeadline(a)
			got := want{d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Missing}
			if dated != (tt.want.status != "") || got.status != tt.want.status || got.deprecated != tt.want.deprecated ||
				got.disallowed != tt.want.disallowed || !slices.Equal(got.missing, tt.want.missing) || d.Inferred != (len(tt.want.missing) > 0) {
				t.Errorf("got %+v, %v; want %+v", d, dated, tt.want)
			}
		})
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
