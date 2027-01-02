// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The package promises that every function is safe for concurrent use. These tests are the check
// of that promise, and the race detector is what makes them one:
//
//	go test -race -count=1 -run '^TestConcurrent' .

const (
	// concurrentCallers are the goroutines that make each call at once.
	concurrentCallers = 8
	// coldStarts is how many processes try each call under the race detector. One start saw a
	// planted race 75% of the time at worst, on busy CPUs; five would
	// miss one in a thousand, if starts are independent.
	coldStarts = 5
	// coldCallEnv names the one call a child process of TestConcurrentColdStart makes.
	coldCallEnv = "PQCDATASET_COLD_CALL"
	// coldCallMade, and the name, is what that child prints once every caller has returned.
	coldCallMade = "cold call made: "
)

// both keeps the two results of a call.
func both[A, B any](a A, b B) any { return []any{a, b} }

// The arguments are written out, and shared by every caller: a function that made them would load
// beforehand what the callers must load at once.
var (
	coldMetadata = map[string]string{"algorithmFamily": "ECDSA", "algorithmName": "ECDSA-P-256-SHA-256", "keyLength": "256"}
	coldAsset    = Asset{
		Family:  Family{Name: "ECDSA", PQCStatus: Vulnerable, Kind: KindSignature},
		Name:    "ECDSA-P-256",
		Curve:   Curve{Name: "nist/P-256", Bits: 256, Class: Weierstrass},
		KeyBits: 256,
	}
	coldFamily        = Family{Name: "RSA", Deadlines: []Deadline{{Source: SourceCNSA2, MigrateBy: 2030}}}
	coldAssetDeadline = AssetDeadline{Deadline: Deadline{DisallowedAfter: 2035}}
	coldLibrary       = Library{
		Library: "go/crypto", Purls: []string{"pkg:golang/golang.org/x/crypto"}, KEM: Support{Status: SupportAvailable, Since: "0.1.0"},
		TLSDefaultGroups: []TLSDefaultGroups{{Since: "0.1.0", Groups: []string{"X25519"}}},
	}
	coldLibraries = Libraries{[]Library{coldLibrary}, map[string]*Library{"pkg:golang/golang.org/x/crypto": &coldLibrary}}
)

// entryPoints are every exported function and method, and every sync.Once value of the package.
// TestConcurrentEntryPointsAreAllListed keeps the list complete.
var entryPoints = map[string]func() any{
	"load":           func() any { return both(load()) },
	"loadClassical":  func() any { return both(loadClassical()) },
	"loadLibraries":  func() any { return both(loadLibraries()) },
	"loadProfiles":   func() any { return both(loadProfiles()) },
	"loadReference":  func() any { return both(loadReference()) },
	"loadTLS":        func() any { return both(loadTLS()) },
	"gateRun":        func() any { return gateRun() },
	"gateDigitJoins": func() any { return gateDigitJoins() },
	"nistScope":      func() any { return nistScope() },

	"AssetFromMetadata": func() any { return both(AssetFromMetadata(coldMetadata)) },
	"Assess":            func() any { return Assess(coldAsset) },
	"Classify":          func() any { return both(Classify(coldMetadata)) },
	"ClassifyClassical": func() any { return both(ClassifyClassical(coldMetadata)) },
	"ComponentPath":     func() any { return both(ComponentPath([]Path{Swap, Redesign, Swap})) },
	"Curves":            func() any { return Curves() },
	"DHGroups":          func() any { return DHGroups() },
	"DeadlinesOf":       func() any { return DeadlinesOf(coldAsset) },
	"DefaultLibraries":  func() any { return DefaultLibraries() },
	"Families":          func() any { return Families() },
	"IsTLSSuite":        func() any { return IsTLSSuite("TLS_AES_128_GCM_SHA256") },
	"MigrationPath": func() any {
		return both(MigrationPath(Finding{Status: Vulnerable, Family: "RSA", Source: "dependency", DependencyPurl: "pkg:golang/golang.org/x/crypto"}, &coldLibraries))
	},
	"MigrationPriority": func() any {
		return both(MigrationPriority(Finding{Status: Vulnerable, Family: "ECDSA", Asset: &coldAsset}, Migration{Path: Swap}, ReachabilityReachable))
	},
	"NISTDeadline":    func() any { return both(NISTDeadline(coldAsset)) },
	"NamesAlgorithm":  func() any { return NamesAlgorithm(coldMetadata) },
	"ParseLibraries":  func() any { return both(ParseLibraries(librariesYAML)) },
	"Profiles":        func() any { return Profiles() },
	"Resolve":         func() any { f, n, ok := Resolve("RSA-2048"); return []any{f, n, ok} },
	"ResolveCurve":    func() any { return both(ResolveCurve("ECDSA-P-256")) },
	"ResolveDHGroup":  func() any { return both(ResolveDHGroup("ffdhe2048")) },
	"ResolveTLSGroup": func() any { return both(ResolveTLSGroup("secp256r1")) },
	"Sizes":           func() any { return Sizes() },
	"StatusOf":        func() any { return StatusOf("RSA") },
	"Version":         func() any { return Version() },

	"AssetDeadline.EarliestYear": func() any { return both(coldAssetDeadline.EarliestYear()) },
	"Family.Deadline":            func() any { return both(coldFamily.Deadline(SourceCNSA2)) },
	"Family.EarliestDeadline":    func() any { return both(coldFamily.EarliestDeadline()) },
	"Libraries.DefaultTLSGroups": func() any { return both(coldLibraries.DefaultTLSGroups("go/crypto", "0.2.0")) },
	"Libraries.Entries":          func() any { return coldLibraries.Entries() },
	"Libraries.Support":          func() any { return both(coldLibraries.Support("pkg:golang/golang.org/x/crypto", SupportKEM)) },
	"Priority.Compare":           func() any { return Priority{Level: PriorityLevelP1}.Compare(Priority{Level: PriorityLevelP2}) },
	"Reachability.Valid":         func() any { return ReachabilityUnknown.Valid() },
}

// everyEntryPoint makes every call, each caller starting at a different one, so two functions that
// share a variable run at the same time.
func everyEntryPoint(caller int) any {
	names := slices.Sorted(maps.Keys(entryPoints))
	out := make([]any, len(names))
	for i := range names {
		n := (i + caller*len(names)/concurrentCallers) % len(names)
		out[n] = entryPoints[names[n]]()
	}
	return out
}

// callAtOnce makes one call from every caller together, and checks that all get the same result.
func callAtOnce(t *testing.T, name string, call func(caller int) any) {
	t.Helper()
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	results := make([]any, concurrentCallers)
	for i := range results {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-start
			results[i] = call(i)
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
	for _, r := range results[1:] {
		if !reflect.DeepEqual(r, results[0]) {
			t.Fatalf("%s: two callers at once got %v and %v", name, results[0], r)
		}
	}
}

// Every entry point is called at once by several goroutines as the first thing a process does, so
// what it loads on first use is loaded under contention. A load happens once per process: each
// try is a process of its own, which says that it made the call: one that ran nothing also exits 0.
func TestConcurrentColdStart(t *testing.T) {
	const together = "every entry point"
	if name := os.Getenv(coldCallEnv); name != "" {
		call := everyEntryPoint
		if name != together {
			call = func(int) any { return entryPoints[name]() }
		}
		callAtOnce(t, name, call)
		fmt.Println(coldCallMade + name)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	starts := 1
	if raceDetector {
		starts = coldStarts
	}
	filter := "-test.run=^" + t.Name() + "$"
	for _, name := range append(slices.Sorted(maps.Keys(entryPoints)), together) {
		for i := range starts {
			t.Run(name+"/"+strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				cmd := exec.CommandContext(t.Context(), self, filter, "-test.count=1")
				// history_size: a load is long, and the detector drops a race whose first access it
				// has forgotten. atexit_sleep_ms: every child would sleep a second on exit.
				cmd.Env = append(os.Environ(), coldCallEnv+"="+name, "GORACE=history_size=7 atexit_sleep_ms=0")
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Errorf("%v\n%s", err, out)
				} else if !strings.Contains(string(out), coldCallMade+name+"\n") {
					t.Errorf("the child process did not make the call\n%s", out)
				}
			})
		}
	}
}

// The entry points that branch on what they are given, over every kind of spelling: suites, lists,
// selectors, versions, groups, switched-off entries and plain names, and every kind of finding.
func TestConcurrentClassification(t *testing.T) {
	libraries := DefaultLibraries()
	// The callers meet again at every input: further apart, the detector forgets the first access.
	for _, m := range concurrentMetadata() {
		callAtOnce(t, fmt.Sprint(m), func(int) any {
			f, ok := Classify(m)
			c, _ := ClassifyClassical(m)
			a, _ := AssetFromMetadata(m)
			finding := Finding{Status: f.PQCStatus, Family: f.Name, Primitive: m["algorithmPrimitive"], Asset: &a}
			path, _ := MigrationPath(finding, libraries)
			p, _ := MigrationPriority(finding, path, ReachabilityConfigured)
			return []any{f, ok, c, a, Assess(a), DeadlinesOf(a), path, p}
		})
	}
	for _, f := range concurrentFindings() {
		callAtOnce(t, fmt.Sprintf("%+v", *f), func(int) any {
			path, _ := MigrationPath(*f, libraries)
			reachability := []Reachability{ReachabilityReachable, ReachabilityUnreachable, ReachabilityUnknown, ReachabilityConfigured, ""}
			out := make([]any, len(reachability))
			for i, r := range reachability {
				out[i] = both(MigrationPriority(*f, path, r))
			}
			return both(path, out)
		})
	}
	for _, name := range []string{"go/crypto", "pkg:golang/golang.org/x/crypto", "c/openssl", "no/entry", "pkg:golang/example.com/none"} {
		callAtOnce(t, name, func(int) any {
			return []any{
				both(libraries.Support(name, SupportKEM)), both(libraries.Support(name, SupportSignature)),
				both(libraries.DefaultTLSGroups(name, "0.0.1")), both(libraries.DefaultTLSGroups(name, "999.0.0")),
			}
		})
	}
	for _, spelling := range []string{"", "RSA", "RSA-2048", "RSA-0", "RSA-99999999999999999999", "no such algorithm"} {
		callAtOnce(t, spelling, func(int) any {
			f, n, ok := Resolve(spelling)
			return []any{f, n, ok, both(ResolveCurve(spelling)), both(ResolveDHGroup(spelling)), both(ResolveTLSGroup(spelling))}
		})
	}
}

// concurrentMetadata holds every pair of values of two TLS fields, on a finding that says it is TLS and
// on one that does not, and the other tests' spellings.
func concurrentMetadata() []map[string]string {
	var out []map[string]string
	for i, f := range tlsInvariantValues {
		for _, v := range f.values {
			out = append(out, md(f.field, v, "algorithmFamily", "RSA", "keyLength", "2048"))
			for _, g := range tlsInvariantValues[i+1:] {
				for _, w := range g.values {
					out = append(out, md(f.field, v, g.field, w), md("protocolType", "tls", f.field, v, g.field, w))
				}
			}
		}
	}
	for _, a := range tlsInvariantAnchors {
		out = append(out, a.finding)
	}
	for _, a := range nameAndNumberAtoms {
		out = append(out, md("algorithmName", a.text), md("algorithmFamily", "ECDSA", "algorithmName", a.text, "ellipticCurve", "P-384"))
	}
	for _, e := range genEntries {
		for _, fact := range genFacts {
			m := md("protocolType", "tls", "protocolCipherSuites", e)
			maps.Copy(m, fact)
			out = append(out, m)
		}
	}
	return out
}

// concurrentFindings crosses the fields MigrationPath and MigrationPriority branch on.
func concurrentFindings() []*Finding {
	uses := []Finding{
		{Family: "RSA"},
		{Family: "RSA", Operation: "sign"},
		{Family: "RSA", Primitive: "pke", Operation: "encrypt"},
		{Family: "ECDSA"},
		{Family: "ECDSA", Primitive: "signature"},
		{Family: "ECDH"},
		{Family: "ECDH", Primitive: "key-agree"},
		{Family: "EC"},
		{Family: "EC", AssetType: "certificate"},
		{Family: "DH", Primitive: "kem"},
		{Family: "no such family"},
	}
	purls := []string{"", "pkg:golang/golang.org/x/crypto@v0.1.0", "pkg:golang/github.com/golang-jwt/jwt/v5", "pkg:golang/example.com/none"}
	out := make([]*Finding, 0, 6*len(uses)*len(purls))
	for _, purl := range purls {
		for i := range uses {
			for _, hybrid := range []bool{false, true} {
				f := uses[i]
				f.Status, f.HybridOffered = Vulnerable, hybrid
				direct, dependency, indirect := f, f, f
				direct.Source, direct.LibraryPurl = "direct", purl
				dependency.Source, dependency.DependencyPurl = "dependency", purl
				indirect.Source, indirect.DependencyPurl = "indirect", purl
				indirect.DependencyModule, indirect.DependencyVersion = "module", "999.0.0"
				out = append(out, &direct, &dependency, &indirect)
			}
		}
	}
	return out
}

// A new exported function, or a new value loaded on first use, has to join entryPoints. Only loads
// made with package sync are recognized: a hand-written "if x == nil" is not.
func TestConcurrentEntryPointsAreAllListed(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file.Name(), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			for _, name := range entryPointsOf(d) {
				declared[name] = true
			}
		}
	}
	for name := range declared {
		if _, ok := entryPoints[name]; !ok {
			t.Errorf("%s is not in entryPoints, so nothing calls it concurrently", name)
		}
	}
	for name := range entryPoints {
		if !declared[name] {
			t.Errorf("entryPoints lists %s, which the package does not declare", name)
		}
	}
}

// entryPointsOf names the exported function or method, or the variables and types with a sync.Once, a
// declaration makes.
func entryPointsOf(d ast.Decl) []string {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if !d.Name.IsExported() {
			return nil
		}
		if d.Recv == nil {
			return []string{d.Name.Name}
		}
		receiver := d.Recv.List[0].Type
		if p, ok := receiver.(*ast.StarExpr); ok {
			receiver = p.X
		}
		switch generic := receiver.(type) { // Box[T], Pair[K, V]
		case *ast.IndexExpr:
			receiver = generic.X
		case *ast.IndexListExpr:
			receiver = generic.X
		}
		if name, ok := receiver.(*ast.Ident); ok && name.IsExported() {
			return []string{name.Name + "." + d.Name.Name}
		}
	case *ast.GenDecl:
		var names []string
		for _, spec := range d.Specs {
			switch spec := spec.(type) {
			case *ast.ValueSpec:
				if usesSyncOnce(spec) {
					for _, name := range spec.Names {
						names = append(names, name.Name)
					}
				}
			case *ast.TypeSpec:
				if usesSyncOnce(spec) {
					names = append(names, spec.Name.Name)
				}
			}
		}
		return names
	}
	return nil
}

// usesSyncOnce reports a sync.Once, or a call of sync.OnceFunc, OnceValue or OnceValues, anywhere in
// a declaration.
func usesSyncOnce(declaration ast.Node) (found bool) {
	ast.Inspect(declaration, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			pkg, ok := s.X.(*ast.Ident)
			found = found || ok && pkg.Name == "sync" && strings.HasPrefix(s.Sel.Name, "Once")
		}
		return !found
	})
	return found
}
