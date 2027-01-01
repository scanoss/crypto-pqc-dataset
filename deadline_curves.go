// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"cmp"
	"regexp"
	"strings"
)

// The dates read a curve from every spelling producers use: a name, an IKE
// group number, an object identifier or a parameter set. This file turns each
// into the registry's name before any algorithm is read, so the rest of the
// reader compares names only.

// curveFamilies are the families that are a curve's name and not an algorithm's.
var curveFamilies = map[string]bool{"secp256k1": true, "Brainpool": true}

// ecpGroups are the IKE group numbers of the other NIST curves (RFC 5114). They
// are DH aliases to the rest of the package, so only the dates read them.
var ecpGroups = map[string]string{"DH25": "nist/P-192", "DH26": "nist/P-224"}

// curveNamespaces are the prefixes of CycloneDX's curve names. A name under one
// is a real curve; NIST's are all in the registry, so any other is none of them.
var curveNamespaces = map[string]bool{
	"anssi": true, "bls": true, "bn": true, "brainpool": true, "gost": true, "mnt": true, "nist": true,
	"nums": true, "oscaa": true, "other": true, "secg": true, "wtls": true, "x962": true, "x963": true,
}

var (
	// oidPrefix is the URN or label before a dotted identifier.
	oidPrefix = regexp.MustCompile(`(?i)\b(?:urn:)?oid:\s*`)
	// edwardsName is the usual name of a signature on an Edwards curve, by the
	// size of its field: "Ed521".
	edwardsName = regexp.MustCompile(`^ED\d{3,}$`)
	// sizedNISTCurve is a NIST prime curve as some libraries name it: "NIST256p".
	sizedNISTCurve = regexp.MustCompile(`(?i)^nist(\d{3})p$`)
)

// curvePlaceholders are words producers write for a curve they do not know.
var curvePlaceholders = map[string]bool{
	"": true, "UNKNOWN": true, "NONE": true, "NULL": true, "NIL": true, "NA": true,
	"UNSPECIFIED": true, "UNDEFINED": true, "UNNAMED": true,
}

// curveNamed gives a registry curve, or one with only its name when it is a
// known name the registry does not have.
func curveNamed(name string) Curve {
	if c, ok := mustLoad().curves.lookup(name); ok {
		return c
	}
	return Curve{Name: name}
}

// curvesSpelled lists the curves a name spells, whole, in a compound or in a
// list. The curve of a hybrid is left out: it is no fact about the classical
// algorithm beside it.
func curvesSpelled(name string) []string {
	d := mustLoad()
	var out []string
	for _, entry := range listSeparators.Split(name, -1) {
		entry = sizedNISTCurve.ReplaceAllString(strings.TrimSpace(entry), "P-$1")
		if curve := curveOIDs[entry]; curve != "" {
			out = append(out, curve)
			continue
		}
		plain, _, rest := d.curveRuns(splitName(entry))
		for i := range plain {
			out = append(out, plain[i].Name)
		}
		for _, part := range rest {
			token := normalize(part)
			if curve := cmp.Or(ikeCurves[token], ecpGroups[token]); curve != "" {
				out = append(out, curve)
			} else if strings.HasPrefix(token, "ED") && edwardsName.MatchString(token) && len(d.curves.all(part)) == 0 {
				out = append(out, part)
			}
		}
	}
	return distinct(out)
}

// fieldCurves lists the curves the curve fields and the parameter set state, ""
// for a curve field that names none.
func fieldCurves(metadata map[string]string) []string {
	var out []string
	for _, key := range curveFields {
		for _, v := range listSeparators.Split(oidPrefix.ReplaceAllString(metadata[key], ""), -1) {
			if !curvePlaceholders[normalize(v)] {
				out = append(out, fieldCurve(strings.TrimSpace(v))...)
			}
		}
	}
	return distinct(append(out, curvesSpelled(metadata[parameterField])...))
}

// fieldCurve reads one value of a curve field.
func fieldCurve(v string) []string {
	if curves := curvesSpelled(v); len(curves) > 0 {
		return curves
	}
	if namespace, name, ok := strings.Cut(v, "/"); ok && curveNamespaces[namespace] && name != "" {
		return []string{v}
	}
	return []string{""}
}

// groupsIn lists the finite-field groups a name spells.
func groupsIn(name string) []string {
	d := mustLoad()
	rows := d.dhGroups.all(name)
	out := make([]string, 0, len(rows))
	for _, i := range rows {
		out = append(out, d.dhGroups.rows[i].Name)
	}
	return out
}

func groupBits(groups []string) []int {
	out := make([]int, 0, len(groups))
	for _, name := range groups {
		g, _ := ResolveDHGroup(name)
		out = append(out, g.Bits)
	}
	return out
}

// curveHasSize reports a key size of the curve: its bits, or those of its
// encoding, a whole number of bytes, with one more on Ed448 (RFC 8032).
// Curve25519 and edwards25519 are also given as 255 bits.
func curveHasSize(c *Curve, n int) bool {
	return n == c.Bits || n == (c.Bits+7)/8*8 || (n == 255 && c.Bits == 256 && c.Class != Weierstrass) ||
		(n == 456 && c.Name == "other/Ed448")
}
