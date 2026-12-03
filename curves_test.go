// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"strings"
	"testing"
)

// Every registry spelling resolves to its own row, whole and inside a name.
func TestEveryCurveSpellingResolves(t *testing.T) {
	for _, c := range Curves() {
		for _, s := range c.spellings() {
			for _, name := range []string{s, "ECDSA-" + s + "-SHA-256"} {
				if got, ok := ResolveCurve(name); !ok || got.Name != c.Name {
					t.Errorf("ResolveCurve(%q) = %q, %v; want %q", name, got.Name, ok, c.Name)
				}
			}
		}
	}
}

// The name after the registry prefix is how libraries spell a curve
// ("brainpoolP256r1", "prime239v1"), so it resolves on its own.
func TestEveryCurveResolvesWithoutItsPrefix(t *testing.T) {
	for _, c := range Curves() {
		bare := c.Name[strings.Index(c.Name, "/")+1:]
		if got, ok := ResolveCurve(bare); !ok || got.Name != c.Name {
			t.Errorf("ResolveCurve(%q) = %q, %v; want %q", bare, got.Name, ok, c.Name)
		}
	}
}

func TestEveryDHGroupSpellingResolves(t *testing.T) {
	for _, g := range DHGroups() {
		for _, s := range g.spellings() {
			if got, ok := ResolveDHGroup(s); !ok || got.Name != g.Name || got.Bits != g.Bits {
				t.Errorf("ResolveDHGroup(%q) = %q %d, %v; want %q %d", s, got.Name, got.Bits, ok, g.Name, g.Bits)
			}
		}
	}
}

// The curve-bearing name shapes measured in the Earnie scan corpus
// (19,937 assets, December 2026), plus the spellings detection rules emit
// for the same curves in other libraries.
func TestResolveCurveOnProducerNames(t *testing.T) {
	for name, want := range map[string]string{
		// Corpus shapes.
		"Curve25519-XSalsa20-Poly1305": "other/Curve25519",
		"ECDSA-P-256-SHA-256":          "nist/P-256",
		"Ed25519":                      "other/Ed25519",
		"Ed25519ph":                    "other/Ed25519",
		"Ed448":                        "other/Ed448",
		"Ed448ph":                      "other/Ed448",
		"SM2":                          "oscaa/SM2",
		"X25519":                       "other/Curve25519",
		"X448":                         "other/Curve448",
		"nist/P-256":                   "nist/P-256",
		"secp256r1":                    "nist/P-256",
		// Library and protocol spellings.
		"NID_X9_62_prime256v1":          "nist/P-256",
		"NID_secp384r1":                 "nist/P-384",
		"ECCurve.NamedCurves.nistP256":  "nist/P-256",
		"ecdsa-sha2-nistp384":           "nist/P-384",
		"ecdh-sha2-nistp521":            "nist/P-521",
		"ECDH-X25519":                   "other/Curve25519",
		"curve25519-sha256":             "other/Curve25519",
		"ES256":                         "nist/P-256",
		"ES256K":                        "secg/secp256k1",
		"P-256K":                        "secg/secp256k1",
		"ECC_SECG_P256K1":               "secg/secp256k1",
		"ECC_NIST_P256":                 "nist/P-256",
		"ECC_NIST_P384":                 "nist/P-384",
		"ECC_NIST_P521":                 "nist/P-521",
		"secg/secp256k1":                "secg/secp256k1",
		"brainpoolP384r1tls13":          "brainpool/brainpoolP384r1",
		"brainpoolP256r1":               "brainpool/brainpoolP256r1",
		"prime239v1":                    "x962/prime239v1",
		"prime192v3":                    "x962/prime192v3",
		"prime192v1":                    "nist/P-192",
		"x962/prime256v1":               "nist/P-256",
		"brainpoolP512t1":               "brainpool/brainpoolP512t1",
		"ECDSA-brainpoolP256r1-SHA-256": "brainpool/brainpoolP256r1",
		"ECDSA-brainpoolP384r1":         "brainpool/brainpoolP384r1",
		"BLS12-381 pairing":             "bls/BLS12-381",
		"BN254 (bn128) pairing":         "bn/bn254",
		"Edwards25519":                  "other/Ed25519",
		"crypto_box-XSalsa20Poly1305":   "other/Curve25519",
		"crypto_box_seal":               "other/Curve25519",
		"crypto_sign_detached":          "other/Ed25519",
	} {
		if got, ok := ResolveCurve(name); !ok || got.Name != want {
			t.Errorf("ResolveCurve(%q) = %q, %v; want %q", name, got.Name, ok, want)
		}
	}
}

// A hybrid's spelling is no curve, and a curve-looking part inside it ("p384"
// in ssh-mldsa87-p384) belongs to the hybrid. The hybrid's row names its
// classical curve instead.
func TestAHybridSpellingIsNoCurve(t *testing.T) {
	for _, name := range []string{
		"X25519MLKEM768", "mlkem768x25519-sha256", "SecP384r1MLKEM1024", "mlkem1024nistp384-sha384",
		"mlkem768nistp256-sha256", "ssh-mldsa87-p384", "ssh-mldsa44-ed25519@openssh.com", "ML-KEM-1024-P384",
		"ECDSA-SecP384r1MLKEM1024", "ECDSA-ssh-mldsa87-p384", "ECDSA-ML-KEM-1024-P384", "ECDSA-mlkem1024nistp384-sha384",
	} {
		if c, ok := ResolveCurve(name); ok {
			t.Errorf("ResolveCurve(%q) = %q; want no curve", name, c.Name)
		}
	}
	for name, curve := range map[string]string{"X25519MLKEM768": "other/Curve25519", "SecP256r1MLKEM768": "nist/P-256", "SecP384r1MLKEM1024": "nist/P-384"} {
		if f, _, _ := Resolve(name); f.Curve != curve {
			t.Errorf("%s names curve %q, want %q", name, f.Curve, curve)
		}
	}
}

// A hash size, a key size or a family without a curve never becomes a curve.
// On ECDSA-SHA384 the 384 is the hash, not P-384.
func TestResolveCurveNeverReadsAHashAsACurve(t *testing.T) {
	for _, name := range []string{
		"ECDSA-SHA384", "ECDSA-SHA256", "ECDSA-SHA512", "SHA384withECDSA", "SHA256withECDSA",
		"ECDSA", "ECDH", "ECDH-cofactor", "ECDSA-deterministic", "ECDH-ES-AES-KW-256",
		"P256K1", "ECDSA-P256K1",
		"ECDSA-P-256-P-384", "ECDSA-SecP384r1MLKEM1024-P-256-P-521", "P-256-secp384r1",
		"AES256", "AES256-GCM", "DES256", "ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"RSA-P-384", "DSA-P-256", "DH-P-256", "ElGamal-P-256",
		"384", "256", "SHA-384", "SHA3-384", "HMAC-SHA384", "RSA-3072", "AES-256-GCM", "SM2DSA-SM3",
	} {
		if c, ok := ResolveCurve(name); ok {
			t.Errorf("ResolveCurve(%q) = %q; want no curve", name, c.Name)
		}
	}
}

// RFC 7919 and RFC 3526 group names resolve to their documented modulus size.
func TestResolveDHGroupSizes(t *testing.T) {
	for name, bits := range map[string]int{
		"ffdhe2048": 2048, "ffdhe3072": 3072, "ffdhe4096": 4096, "ffdhe6144": 6144, "ffdhe8192": 8192,
		"MODP-1536": 1536, "modp2048": 2048, "MODP_3072": 3072, "modp4096": 4096, "modp6144": 6144, "modp8192": 8192,
		"DH1": 768, "DH2": 1024, "DH14": 2048, "DH24": 2048,
		"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha256": 2048, "diffie-hellman-group16-sha512": 4096,
	} {
		if g, ok := ResolveDHGroup(name); !ok || g.Bits != bits {
			t.Errorf("ResolveDHGroup(%q) = %q %d, %v; want %d bits", name, g.Name, g.Bits, ok, bits)
		}
	}
	for _, name := range []string{"DH", "DH-2048", "group14", "ECDH", "X25519"} {
		if g, ok := ResolveDHGroup(name); ok {
			t.Errorf("ResolveDHGroup(%q) = %q; want no group", name, g.Name)
		}
	}
}

// Registries are validated like the families: two rows never share a
// spelling, and every row is complete.
func TestRegistriesRejectBadRows(t *testing.T) {
	for name, yaml := range map[string]string{
		"duplicate alias": "curves:\n  - {name: nist/P-256, class: weierstrass, bits: 256, aliases: [P256]}\n  - {name: nist/P-384, class: weierstrass, bits: 384, aliases: [p-256]}\n",
		"bad class":       "curves:\n  - {name: nist/P-256, class: round, bits: 256}\n",
		"bare name":       "curves:\n  - {name: P-256, class: weierstrass, bits: 256}\n",
		"curve no bits":   "curves:\n  - {name: nist/P-256, class: weierstrass}\n",
		"group no bits":   "dh_groups:\n  - {name: ffdhe2048, source: RFC 7919}\n",
		"group no source": "dh_groups:\n  - {name: ffdhe2048, bits: 2048}\n",
		"unknown key":     "curves:\n  - {name: nist/P-256, class: weierstrass, bits: 256, size: 256}\n",
	} {
		if _, err := parse([]byte("version: 1.0.0\n" + yaml)); err == nil {
			t.Errorf("%s: parse accepted it", name)
		}
	}
}
