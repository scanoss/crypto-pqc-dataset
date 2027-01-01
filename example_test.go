// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset_test

import (
	"fmt"
	"slices"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
)

func ExampleClassify() {
	family, ok := pqcdataset.Classify(map[string]string{"algorithmFamily": "RSAES-OAEP"})
	if !ok {
		return
	}
	nist, _ := family.Deadline(pqcdataset.SourceNISTIR8547)
	earliest, _ := family.EarliestDeadline()
	fmt.Println(family.Name, family.PQCStatus, nist.DeprecatedAfter, nist.DisallowedAfter, earliest)
	// Output: RSA vulnerable 2030 2035 2030
}

func ExampleClassify_algorithmName() {
	// CycloneDX has no RSA family, so a finding may only name the algorithm.
	family, _ := pqcdataset.Classify(map[string]string{"algorithmName": "RSA-PKCS1v15-SHA256"})
	fmt.Println(family.Name, family.PQCStatus)
	// Output: RSA vulnerable
}

func ExampleStatusOf() {
	for _, spelling := range []string{"ECDSA", "ML-KEM-768", "SLH-DSA", "X-Wing", "HMAC", "HPKE"} {
		fmt.Println(spelling, pqcdataset.StatusOf(spelling))
	}
	// Output:
	// ECDSA vulnerable
	// ML-KEM-768 safe
	// SLH-DSA safe
	// X-Wing hybrid
	// HMAC not_applicable
	// HPKE unassessed
}

func ExampleResolve() {
	for _, spelling := range []string{"rsassa_pss", "RSA-2048", "RIPEMD-128"} {
		family, parameter, ok := pqcdataset.Resolve(spelling)
		fmt.Println(spelling, family.Name, parameter, ok)
	}
	// Output:
	// rsassa_pss RSA 0 true
	// RSA-2048 RSA 2048 true
	// RIPEMD-128  0 false
}

func ExampleMigrationPriority() {
	f := pqcdataset.Finding{Status: pqcdataset.Vulnerable, Family: "ECDH", Primitive: "key-agree", Source: "direct"}
	m, _ := pqcdataset.MigrationPath(f, nil)
	p, _ := pqcdataset.MigrationPriority(f, m, pqcdataset.ReachabilityReachable)
	fmt.Println(p.Level, p.Rule, p.Path)
	fmt.Println(p.Reason)
	// Output:
	// P1 reachable_key_exchange redesign
	// reachable key exchange or encryption: recorded data can be decrypted later
}

func ExamplePriority_Compare() {
	plan := []pqcdataset.Priority{
		{Level: pqcdataset.PriorityLevelP3, Path: pqcdataset.Upgrade},
		{Level: pqcdataset.PriorityLevelP1, DeadlineYear: 2030, Path: pqcdataset.Redesign},
		{Level: pqcdataset.PriorityLevelP1, DeadlineYear: 2030, Path: pqcdataset.Upgrade},
	}
	slices.SortFunc(plan, pqcdataset.Priority.Compare)
	for _, p := range plan {
		fmt.Println(p.Level, p.Path)
	}
	// Output:
	// P1 upgrade
	// P1 redesign
	// P3 upgrade
}

func ExampleAssess() {
	asset, ok := pqcdataset.AssetFromMetadata(map[string]string{"algorithmFamily": "ECDSA", "algorithmName": "ECDSA-P-256-SHA-256"})
	if !ok {
		return
	}
	fmt.Println(asset.Curve.Name)
	for _, v := range pqcdataset.Assess(asset) {
		fmt.Println(v.Profile, v.Outcome)
	}
	unknown, _ := pqcdataset.AssetFromMetadata(map[string]string{"algorithmFamily": "ECDSA"})
	v := pqcdataset.Assess(unknown)[0]
	fmt.Println(v.Profile, v.Outcome, v.Missing)
	// Output:
	// nist/P-256
	// nsa-pp-26-4956 disallowed
	// cnsa-2.0 deprecated
	// cnsa-1.0 disallowed
	// nist-ir-8547 deprecated
	// nist-sp800-131a-r3 approved
	// nist-transitions deprecated
	// nsa-pp-26-4956 unverified [curve]
}

func ExampleClassifyClassical() {
	for _, metadata := range []map[string]string{
		{"algorithmFamily": "MD5"},
		{"algorithmName": "HmacSHA1"},
		{"algorithmFamily": "RSA", "keyLength": "1024"},
		{"algorithmFamily": "RSA"},
		{"algorithmName": "AES-256-GCM"},
	} {
		a, _ := pqcdataset.ClassifyClassical(metadata)
		fmt.Println(a.Status, a.Family, a.Missing, len(a.Citations) > 0)
	}
	md5, _ := pqcdataset.ClassifyClassical(map[string]string{"algorithmFamily": "MD5"})
	fmt.Println(md5.Citations[0].Document, md5.Citations[0].Section)
	// Output:
	// broken MD5 [] true
	// deprecated SHA-1 [] true
	// deprecated RSA [] true
	// unassessed RSA [key_bits] false
	// acceptable AES [] false
	// RFC 6151, Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms Sec. 2 and Sec. 2.1
}

func ExampleNISTDeadline() {
	for _, metadata := range []map[string]string{
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"},
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"},
		{"algorithmFamily": "ECDSA"}, // curve unknown
		{"algorithmFamily": "ECDH", "algorithmName": "X25519"},
		{"algorithmFamily": "RSASSA-PSS", "keyLength": "2048"},
		{"algorithmFamily": "RSASSA-PSS"}, // size unknown
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-192"},
	} {
		asset, ok := pqcdataset.AssetFromMetadata(metadata)
		if !ok {
			continue // no known algorithm
		}
		d, dated := pqcdataset.NISTDeadline(asset)
		if !dated {
			fmt.Println(asset.Family.Name, asset.Curve.Name, "has no NIST date")
			continue
		}
		fmt.Println(asset.Family.Name, d.Status, d.DeprecatedAfter, d.DisallowedAfter, d.Inferred, d.Missing)
	}
	// Output:
	// ECDSA deprecated 0 2027 false []
	// ECDSA approved 2028 2032 false []
	// ECDSA deprecated 0 2027 true [curve]
	// ECDH other/Curve25519 has no NIST date
	// RSA approved 2028 2032 false []
	// RSA approved 2028 2032 true [key_bits]
	// ECDSA disallowed 0 0 false []
}

func ExampleDeadlinesOf() {
	asset, _ := pqcdataset.AssetFromMetadata(map[string]string{"algorithmFamily": "ECDH", "ellipticCurve": "P-256"})
	for _, d := range pqcdataset.DeadlinesOf(asset) {
		year, _ := d.EarliestYear()
		fmt.Println(d.Source, year, d.URL)
	}
	// Output:
	// NIST Transition Timelines 2027 https://csrc.nist.gov/projects/crypto-transitions/timelines
	// CNSA 2.0 2030
}
