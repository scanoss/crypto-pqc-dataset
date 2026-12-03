// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"encoding/json"
	"os"
	"testing"
)

// corpus loads the metadata maps named by PQCDATASET_CORPUS, a JSON array of
// finding metadata (for example every asset of a set of scans); the
// benchmarks skip without it.
func corpus(b *testing.B) []map[string]string {
	b.Helper()
	path := os.Getenv("PQCDATASET_CORPUS")
	if path == "" {
		b.Skip("PQCDATASET_CORPUS is not set")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // a benchmark input the developer names
	if err != nil {
		b.Fatal(err)
	}
	var assets []map[string]string
	if err := json.Unmarshal(raw, &assets); err != nil {
		b.Fatal(err)
	}
	return assets
}

func BenchmarkClassifyCorpus(b *testing.B) {
	assets := corpus(b)
	b.ResetTimer()
	for b.Loop() {
		for _, m := range assets {
			Classify(m)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(assets)), "ns/asset")
}

func BenchmarkAssessCorpus(b *testing.B) {
	assets := corpus(b)
	b.ResetTimer()
	for b.Loop() {
		for _, m := range assets {
			if a, ok := AssetFromMetadata(m); ok {
				Assess(a)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(assets)), "ns/asset")
}
