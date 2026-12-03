// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import "testing"

// PQC-relevant names that producers emit only as algorithmName.
func TestPQCRelevantNamesResolve(t *testing.T) {
	for name, want := range map[string]Status{
		"RSA/ECDSA": Vulnerable, "Edwards25519": Vulnerable, "P-256": Vulnerable, "MuSig2-BIP327-secp256k1": Vulnerable,
		"BLS12-381 pairing": Vulnerable, "Groth16": Vulnerable, "Paillier": Vulnerable,
		"FrodoKEM": Safe, "SNTRUP761": Safe, "McEliece": Safe,
		"X-Wing": Hybrid, "ML-KEM-768-P256": Hybrid, "KitchenSink-ML-KEM-768-X25519": Hybrid,
	} {
		if got := StatusOf(name); got != want {
			t.Errorf("StatusOf(%q) = %s, want %s", name, got, want)
		}
	}
}

// SSH composite host keys (draft-sun-ssh-composite-sigs-02 Table 2,
// draft-miller-sshm-composite-sigs-01) and the OpenSSH ML-KEM-1024/P-384 kex
// name each have a curated row. v1.4.0 already called the SSH names a generic
// hybrid and left the kex name unassessed.
func TestHybridNamesHaveTheirRow(t *testing.T) {
	for name, family := range map[string]string{
		"ssh-mldsa44-ed25519":             "Composite-ML-DSA",
		"ssh-mldsa44-ed25519@openssh.com": "Composite-ML-DSA",
		"ssh-mldsa44-es256":               "Composite-ML-DSA",
		"ssh-mldsa65-ed25519":             "Composite-ML-DSA",
		"ssh-mldsa65-es256":               "Composite-ML-DSA",
		"ssh-mldsa87-ed448":               "Composite-ML-DSA",
		"ssh-mldsa87-es384":               "Composite-ML-DSA",
		"ssh-mldsa87-p384":                "Composite-ML-DSA",
		"mlkem1024nistp384-sha384":        "SecP384r1MLKEM1024",
	} {
		f, ok := Classify(map[string]string{"algorithmName": name})
		if !ok || f.Name != family || f.PQCStatus != Hybrid {
			t.Errorf("Classify(%q) = %s %s, %v; want %s hybrid", name, f.Name, f.PQCStatus, ok, family)
		}
	}
}
