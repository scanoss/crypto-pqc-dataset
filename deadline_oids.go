// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

// curveOIDs are the curves' object identifiers (SEC 2, RFC 5480, RFC 5639,
// RFC 8410, ANS X9.62). They are matched whole: normalize drops the dots, and
// other identifiers could then spell the same digits.
var curveOIDs = map[string]string{
	"1.2.840.10045.3.1.1": "nist/P-192",
	"1.2.840.10045.3.1.2": "x962/prime192v2",
	"1.2.840.10045.3.1.3": "x962/prime192v3",
	"1.2.840.10045.3.1.4": "x962/prime239v1",
	"1.2.840.10045.3.1.5": "x962/prime239v2",
	"1.2.840.10045.3.1.6": "x962/prime239v3",
	"1.2.840.10045.3.1.7": "nist/P-256",

	"1.2.840.10045.3.0.1": "x962/c2pnb163v1", "1.2.840.10045.3.0.2": "x962/c2pnb163v2", "1.2.840.10045.3.0.3": "x962/c2pnb163v3",
	"1.2.840.10045.3.0.4": "x962/c2pnb176w1", "1.2.840.10045.3.0.5": "x962/c2tnb191v1", "1.2.840.10045.3.0.6": "x962/c2tnb191v2",
	"1.2.840.10045.3.0.7": "x962/c2tnb191v3", "1.2.840.10045.3.0.10": "x962/c2pnb208w1", "1.2.840.10045.3.0.11": "x962/c2tnb239v1",
	"1.2.840.10045.3.0.12": "x962/c2tnb239v2", "1.2.840.10045.3.0.13": "x962/c2tnb239v3", "1.2.840.10045.3.0.16": "x962/c2pnb272w1",
	"1.2.840.10045.3.0.17": "x962/c2pnb304w1", "1.2.840.10045.3.0.18": "x962/c2tnb359v1", "1.2.840.10045.3.0.19": "x962/c2pnb368w1",
	"1.2.840.10045.3.0.20": "x962/c2tnb431r1",

	"1.3.132.0.1": "nist/K-163", "1.3.132.0.2": "secg/sect163r1", "1.3.132.0.3": "secg/sect239k1",
	"1.3.132.0.4": "secg/sect113r1", "1.3.132.0.5": "secg/sect113r2", "1.3.132.0.6": "secg/secp112r1",
	"1.3.132.0.7": "secg/secp112r2", "1.3.132.0.8": "secg/secp160r1", "1.3.132.0.9": "secg/secp160k1",
	"1.3.132.0.10": "secg/secp256k1", "1.3.132.0.15": "nist/B-163", "1.3.132.0.16": "nist/K-283",
	"1.3.132.0.17": "nist/B-283", "1.3.132.0.22": "secg/sect131r1", "1.3.132.0.23": "secg/sect131r2",
	"1.3.132.0.24": "secg/sect193r1", "1.3.132.0.25": "secg/sect193r2", "1.3.132.0.26": "nist/K-233",
	"1.3.132.0.27": "nist/B-233", "1.3.132.0.28": "secg/secp128r1", "1.3.132.0.29": "secg/secp128r2",
	"1.3.132.0.30": "secg/secp160r2", "1.3.132.0.31": "secg/secp192k1", "1.3.132.0.32": "secg/secp224k1",
	"1.3.132.0.33": "nist/P-224", "1.3.132.0.34": "nist/P-384", "1.3.132.0.35": "nist/P-521",
	"1.3.132.0.36": "nist/K-409", "1.3.132.0.37": "nist/B-409", "1.3.132.0.38": "nist/K-571", "1.3.132.0.39": "nist/B-571",

	"1.3.36.3.3.2.8.1.1.1": "brainpool/brainpoolP160r1", "1.3.36.3.3.2.8.1.1.2": "brainpool/brainpoolP160t1",
	"1.3.36.3.3.2.8.1.1.3": "brainpool/brainpoolP192r1", "1.3.36.3.3.2.8.1.1.4": "brainpool/brainpoolP192t1",
	"1.3.36.3.3.2.8.1.1.5": "brainpool/brainpoolP224r1", "1.3.36.3.3.2.8.1.1.6": "brainpool/brainpoolP224t1",
	"1.3.36.3.3.2.8.1.1.7": "brainpool/brainpoolP256r1", "1.3.36.3.3.2.8.1.1.8": "brainpool/brainpoolP256t1",
	"1.3.36.3.3.2.8.1.1.9": "brainpool/brainpoolP320r1", "1.3.36.3.3.2.8.1.1.10": "brainpool/brainpoolP320t1",
	"1.3.36.3.3.2.8.1.1.11": "brainpool/brainpoolP384r1", "1.3.36.3.3.2.8.1.1.12": "brainpool/brainpoolP384t1",
	"1.3.36.3.3.2.8.1.1.13": "brainpool/brainpoolP512r1", "1.3.36.3.3.2.8.1.1.14": "brainpool/brainpoolP512t1",

	"1.2.156.10197.1.301": "oscaa/SM2",
	"1.3.101.110":         "other/Curve25519", "1.3.101.111": "other/Curve448",
	"1.3.101.112": "other/Ed25519", "1.3.101.113": "other/Ed448",
}
