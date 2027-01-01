// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"regexp"
	"strings"
)

// rsaScheme tells apart the RSA schemes NIST dates on their own; empty is any other.
type rsaScheme string

const (
	// schemePKCS1Encryption is RSA PKCS #1 v1.5 encryption or key transport.
	schemePKCS1Encryption rsaScheme = "pkcs1-v1_5-encryption"
	// schemePKCS1 is PKCS #1 v1.5 with nothing to tell encryption from signatures.
	schemePKCS1 rsaScheme = "pkcs1-v1_5"
	// schemeX931 is the ANS X9.31 signature.
	schemeX931 rsaScheme = "x9.31-signature"
)

// rsaEvidence is what the metadata says about the scheme of an RSA algorithm.
type rsaEvidence struct {
	pkcs1, x931, other bool // other is OAEP or PSS
	encrypts, signs    bool
}

func (e rsaEvidence) or(f rsaEvidence) rsaEvidence {
	return rsaEvidence{
		e.pkcs1 || f.pkcs1, e.x931 || f.x931, e.other || f.other,
		e.encrypts || f.encrypts, e.signs || f.signs,
	}
}

// schemes lists the schemes the evidence supports.
func (e rsaEvidence) schemes() []rsaScheme {
	var out []rsaScheme
	if e.x931 {
		out = append(out, schemeX931)
	}
	if e.pkcs1 && e.encrypts {
		out = append(out, schemePKCS1Encryption)
	}
	if e.pkcs1 && !e.encrypts && (e.other || !e.signs) {
		out = append(out, schemePKCS1)
	}
	if e.other || (e.pkcs1 && e.signs) || len(out) == 0 {
		out = append(out, "") // a PKCS #1 signature has the dates of any other scheme
	}
	return out
}

var (
	pkcs1Scheme = regexp.MustCompile(`(?i)pkcs[#_\-\s]*1(?:\D|$)|rsa1[_.\-]5`)
	x931Scheme  = regexp.MustCompile(`(?i)x9[._\-]?31(?:\D|$)`)
	otherScheme = regexp.MustCompile(`(?i)oaep|pss|pkcs[#_\-\s]*1[_\-\s]*v2`)
	// iso9796 is a signature NIST's page does not name.
	iso9796     = regexp.MustCompile(`(?i)iso[\s_\-]*9796`)
	encryptUse  = regexp.MustCompile(`(?i)encrypt|decrypt|encaps|decaps|wrap|transport|encipher|decipher`)
	signUse     = regexp.MustCompile(`(?i)sign|verif`)
	encryptName = regexp.MustCompile(`(?i)rsaes|rsa1[_.\-]5`)
	// PKCS #1 v1.5 takes a digest to sign and none to encrypt.
	signName = regexp.MustCompile(`(?i)rsassa|sha|md[245]|ripemd`)
)

// evidenceIn reads what an RSA name or padding says of its scheme and use.
func evidenceIn(name string) rsaEvidence {
	other := otherScheme.MatchString(name)
	return rsaEvidence{
		pkcs1: !other && pkcs1Scheme.MatchString(name), x931: x931Scheme.MatchString(name), other: other,
		encrypts: encryptName.MatchString(name), signs: signName.MatchString(name),
	}
}

// useIn reads the use of an RSA key from the operation and the primitive. The
// primitive "pke" says nothing: producers write it on every RSA finding.
func useIn(metadata map[string]string) rsaEvidence {
	operation, primitive := metadata["operation"], strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"]))
	return rsaEvidence{
		encrypts: encryptUse.MatchString(operation) || primitive == "kem" || primitive == "key-wrap",
		signs:    signUse.MatchString(operation) || primitive == "signature",
	}
}
