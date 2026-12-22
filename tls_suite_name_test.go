// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import "testing"

func TestIsTLSSuite(t *testing.T) {
	for name, want := range map[string]bool{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": true, "ECDHE-RSA-AES128-GCM-SHA256": true, "TLS_AES_128_GCM_SHA256": true,
		"ECDHE-RSA": false, "RSA-SHA256": false, "HIGH": false, "AES128": false, "": false,
	} {
		if got := IsTLSSuite(name); got != want {
			t.Errorf("IsTLSSuite(%q) = %v, want %v", name, got, want)
		}
	}
}
