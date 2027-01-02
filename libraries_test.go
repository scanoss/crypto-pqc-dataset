// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bufio"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// staleAfter is how long a planned or none entry stays valid before it is researched again.
const staleAfter = 90 * 24 * time.Hour

type snapshotRow struct {
	purls []string
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func readSnapshot(t *testing.T) map[string]snapshotRow {
	t.Helper()
	rows := map[string]snapshotRow{}
	for _, line := range readLines(t, "testdata/crypto-rules-libraries.txt") {
		f := strings.Split(line, "\t")
		if len(f) != 2 {
			t.Fatalf("snapshot line %q: want id and purls", line)
		}
		row := snapshotRow{}
		if f[1] != "-" {
			row.purls = strings.Split(f[1], ",")
		}
		rows[f[0]] = row
	}
	return rows
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return out
}

// Every library of the rule set has an entry, or is listed as pending.
func TestLibrariesCoverage(t *testing.T) {
	snapshot := readSnapshot(t)
	pending := map[string]bool{}
	for _, id := range readLines(t, "testdata/libraries-pending.txt") {
		if _, ok := snapshot[id]; !ok {
			t.Errorf("pending %s is not in the snapshot", id)
		}
		pending[id] = true
	}
	entries := map[string]Library{}
	for _, e := range DefaultLibraries().Entries() {
		entries[e.Library] = e
	}
	for id, row := range snapshot {
		e, ok := entries[id]
		switch {
		case ok && pending[id]:
			t.Errorf("%s has an entry and is still pending", id)
		case !ok && !pending[id]:
			t.Errorf("%s has no entry", id)
		case !ok:
			continue
		}
		if !slices.Equal(sorted(e.Purls), row.purls) {
			t.Errorf("%s: purls %v, the snapshot says %v", id, e.Purls, row.purls)
		}
	}
	for id := range entries {
		if _, ok := snapshot[id]; !ok {
			t.Errorf("entry %s is not in the snapshot", id)
		}
	}
}

// staleEnv turns TestLibrariesNotStale on: "all" checks every entry, and the path of an earlier
// libraries.yaml only the entries that differ from it.
const staleEnv = "PQCDATASET_STALE"

// A planned or none entry is researched again after three months. Entries age without a commit, so
// a plain test run leaves this out: a scheduled run checks every entry, and a pull request the ones
// it changes.
func TestLibrariesNotStale(t *testing.T) {
	var base map[string]Library
	switch against := os.Getenv(staleEnv); against {
	case "":
		t.Skipf("%s is not set", staleEnv)
	case "all":
	default:
		base = readLibraries(t, against)
	}
	entries := DefaultLibraries().Entries()
	problems := staleLibraries(entries, base, time.Now())
	for _, problem := range problems {
		t.Error(problem)
	}
	t.Logf("stale entries: %d of %d", len(problems), len(entries)) // read by library-age.sh
}

// readLibraries reads the entries of an earlier libraries.yaml by id. It does not validate them: a
// change may tighten the format.
func readLibraries(t *testing.T, path string) map[string]Library {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []Library
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("%s holds no entries", path)
	}
	byID := map[string]Library{}
	for i := range entries {
		byID[entries[i].Library] = entries[i]
	}
	return byID
}

// staleLibraries says which planned or none entries were checked longer ago than staleAfter; with a
// base, only among the entries that are new or differ from it.
func staleLibraries(entries []Library, base map[string]Library, now time.Time) []string {
	var problems []string
	for i := range entries {
		e := &entries[i]
		if e.KEM.Status != SupportPlanned && e.KEM.Status != SupportNone &&
			e.Signature.Status != SupportPlanned && e.Signature.Status != SupportNone {
			continue
		}
		if before, ok := base[e.Library]; ok && reflect.DeepEqual(*e, before) {
			continue
		}
		checked, err := time.Parse(time.DateOnly, e.CheckedAt)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: checked_at %q", e.Library, e.CheckedAt))
		case now.Sub(checked) > staleAfter:
			problems = append(problems, fmt.Sprintf("%s: checked %s, older than three months", e.Library, e.CheckedAt))
		}
	}
	return problems
}

func TestStaleLibraries(t *testing.T) {
	none := func(id, checked, note string) Library {
		return Library{Library: id, KEM: Support{Status: SupportNone, Note: note}, Signature: Support{Status: SupportNotApplicable}, CheckedAt: checked}
	}
	available := Library{Library: "a/available", KEM: Support{Status: SupportAvailable}, Signature: Support{Status: SupportNotApplicable}, CheckedAt: "2020-01-01"}
	entries := []Library{none("a/old", "2026-11-11", ""), none("a/new", "2027-02-01", ""), none("a/undated", "", ""), available}
	limit := time.Date(2027, 2, 9, 0, 0, 0, 0, time.UTC)
	old, undated := "a/old: checked 2026-11-11, older than three months", `a/undated: checked_at ""`
	for name, tc := range map[string]struct {
		base map[string]Library
		now  time.Time
		want []string
	}{
		"ninety days":             {nil, limit, []string{undated}},
		"a moment more":           {nil, limit.Add(1), []string{old, undated}},
		"unchanged":               {map[string]Library{"a/old": entries[0], "a/undated": entries[2]}, limit.Add(1), nil},
		"changed, date untouched": {map[string]Library{"a/old": none("a/old", "2026-11-11", "before"), "a/undated": entries[2]}, limit.Add(1), []string{old}},
		"added":                   {map[string]Library{"a/undated": entries[2]}, limit.Add(1), []string{old}},
	} {
		if got := staleLibraries(entries, tc.base, tc.now); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q; want %q", name, got, tc.want)
		}
	}
}

func TestLibrariesSchema(t *testing.T) {
	valid := `
- library: go/go-jose-v4
  purls: [pkg:golang/github.com/go-jose/go-jose/v4]
  kem: { status: none }
  signature: { status: planned, note: "JOSE ML-DSA is an IETF draft", sources: ["https://example.org/draft"] }
  checked_at: 2026-11-10
- library: java/bouncycastle
  purls: [pkg:maven/org.bouncycastle/bcprov-jdk18on, pkg:maven/org.bouncycastle/bctls-jdk18on]
  kem: { status: available, since: "1.79", apis: ["org.example.MLKEM"], sources: ["https://example.org/notes"] }
  signature: { status: not_applicable }
- library: c/blst
  purls: [pkg:github/supranational/blst]
  kem: { status: not_applicable }
  signature: { status: none }
  checked_at: 2026-11-10
- library: cpp/blst
  purls: [pkg:github/supranational/blst]
  kem: { status: not_applicable }
  signature: { status: none }
  checked_at: 2026-11-10
`
	l, err := ParseLibraries([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := l.Support("pkg:golang/github.com/go-jose/go-jose/v4@v4.1.7", SupportSignature); !ok || s.Status != SupportPlanned {
		t.Errorf("go-jose signature: %+v %v", s, ok)
	}
	if s, ok := l.Support("pkg:maven/org.bouncycastle/bctls-jdk18on@1.80", SupportKEM); !ok || s.Status != SupportAvailable {
		t.Errorf("a second purl of a library: %+v %v", s, ok)
	}
	if _, ok := l.Support("pkg:npm/unknown", SupportKEM); ok {
		t.Error("an unknown purl has support")
	}
	const ok = "kem: {status: not_applicable}, signature: {status: not_applicable}"
	for name, doc := range map[string]string{
		"available without since":   "- {library: a/b, kem: {status: available, apis: [x], sources: ['https://y']}, signature: {status: none}, checked_at: 2026-11-10}",
		"available without apis":    "- {library: a/b, kem: {status: available, since: '1', sources: ['https://y']}, signature: {status: none}, checked_at: 2026-11-10}",
		"available without source":  "- {library: a/b, kem: {status: available, since: '1', apis: [x]}, signature: {status: none}, checked_at: 2026-11-10}",
		"planned without source":    "- {library: a/b, kem: {status: planned}, signature: {status: none}, checked_at: 2026-11-10}",
		"none without checked_at":   "- {library: a/b, kem: {status: none}, signature: {status: none}}",
		"none with since":           "- {library: a/b, kem: {status: none, since: '1'}, signature: {status: none}, checked_at: 2026-11-10}",
		"source not a URL":          "- {library: a/b, kem: {status: planned, sources: [somewhere]}, signature: {status: none}, checked_at: 2026-11-10}",
		"checked in the future":     "- {library: a/b, kem: {status: none}, signature: {status: none}, checked_at: 2999-01-01}",
		"unknown status":            "- {library: a/b, kem: {status: maybe}, signature: {status: none}, checked_at: 2026-11-10}",
		"unknown key":               "- {library: a/b, purl: 'pkg:npm/x', " + ok + "}",
		"versioned purl":            "- {library: a/b, purls: ['pkg:npm/x@1'], " + ok + "}",
		"duplicate library":         "- {library: a/b, " + ok + "}\n- {library: a/b, " + ok + "}",
		"shared purl, other status": "- {library: c/x, purls: ['pkg:github/o/x'], " + ok + "}\n- {library: cpp/x, purls: ['pkg:github/o/x'], kem: {status: none}, signature: {status: none}, checked_at: 2026-11-10}",
	} {
		if _, err := ParseLibraries([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPurlBase(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:golang/github.com/go-jose/go-jose/v4@v4.1.4":                          "pkg:golang/github.com/go-jose/go-jose/v4",
		"pkg:golang/github.com/go-jose/go-jose/v4":                                 "pkg:golang/github.com/go-jose/go-jose/v4",
		"pkg:npm/@types/node@20.1.0":                                               "pkg:npm/%40types/node",
		"pkg:npm/@types/node":                                                      "pkg:npm/%40types/node",
		"pkg:npm/%40types/node@20.1.0":                                             "pkg:npm/%40types/node",
		"pkg:maven/org.example/pqc@1.0?repository_url=https://repo.example.com/m2": "pkg:maven/org.example/pqc",
		"pkg:maven/org.example/pqc@1.0?type=jar":                                   "pkg:maven/org.example/pqc",
		"pkg:golang/golang.org/x/crypto@v0.38.0#ssh/agent":                         "pkg:golang/golang.org/x/crypto",
		"pkg:golang/golang.org/x/crypto#ssh/agent":                                 "pkg:golang/golang.org/x/crypto",
		"pkg:npm/@types/node@20.1.0?vcs_url=git+https://github.com/a/b#lib":        "pkg:npm/%40types/node",
		"pkg:github/openssl/openssl@refs/tags/openssl-3.5.0":                       "pkg:github/openssl/openssl",
		"pkg:golang/golang.org/x/crypto@v1@v2":                                     "pkg:golang/golang.org/x/crypto",
		"":                                                                         "",
	} {
		if got := purlBase(purl); got != want {
			t.Errorf("purlBase(%q) = %q, want %q", purl, got, want)
		}
	}
}

// A scoped npm purl spelled with a literal @ finds its %40 entry.
func TestSupportScopedNpmPurl(t *testing.T) {
	l, err := ParseLibraries([]byte(`
- library: javascript/scoped
  purls: ["pkg:npm/%40acme/crypto"]
  kem: { status: none, sources: ["https://example.org"] }
  signature: { status: available, since: "1.2.0", apis: ["sign"], sources: ["https://example.org"] }
  checked_at: 2026-11-12
`))
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := l.Support("pkg:npm/@acme/crypto@1.0.0", SupportSignature); !ok || s.Since != "1.2.0" {
		t.Errorf("Support = %+v, %v; want the scoped entry", s, ok)
	}
}

// Qualifiers and a subpath, even with a slash inside, do not hide the entry.
func TestSupportPurlWithQualifiersAndSubpath(t *testing.T) {
	l := DefaultLibraries()
	for _, purl := range []string{
		"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?repository_url=https://repo1.maven.org/maven2",
		"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79?type=jar",
		"pkg:golang/golang.org/x/crypto@v0.38.0#ssh/agent",
	} {
		if _, ok := l.Support(purl, SupportKEM); !ok {
			t.Errorf("Support(%q) found no entry", purl)
		}
	}
}

// Every purl that found its entry by cutting at the first @ still finds the same
// one: versions may hold / or @, and qualifiers or a subpath may follow.
func TestPurlBaseKeepsEveryEarlierMatch(t *testing.T) {
	l := DefaultLibraries()
	firstAt := func(purl string) string { base, _, _ := strings.Cut(purl, "@"); return base }
	versions := []string{"", "@1.0.0", "@v4.1.8", "@refs/tags/v1.0", "@release/v1", "@v1@v2", "@1.0/x", "@npm:%40c/d@1.0", "@2.0.0+build.1"}
	tails := []string{"", "?type=jar", "?repository_url=https://repo.example.com/m2", "#sub/dir", "?vcs_url=git@github.com:a/b#x"}
	checked := 0
	for _, e := range l.Entries() {
		for _, stored := range e.Purls {
			for _, v := range versions {
				for _, tail := range tails {
					purl := stored + v + tail
					before, foundBefore := l.byPurl[firstAt(purl)]
					if !foundBefore {
						continue
					}
					checked++
					if now := l.byPurl[purlBase(purl)]; now != before {
						t.Errorf("%s: found %v before, %v now", purl, before.Library, now)
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no purl matched before; the test checks nothing")
	}
}

// Purls as producers spell them: a Go module's namespace arrives lowercased,
// so github.com/ProtonMail/go-crypto arrives as protonmail.
func TestSupportProducerSpelledPurls(t *testing.T) {
	l := DefaultLibraries()
	for _, tt := range []struct {
		purl string
		kind SupportKind
		want SupportStatus
	}{
		{"pkg:golang/github.com/protonmail/go-crypto@v1.8.0", SupportKEM, SupportAvailable},
		{"pkg:golang/github.com/protonmail/gopenpgp/v2@v2.7.5", SupportSignature, SupportNone},
		{"pkg:golang/github.com/azure/azure-sdk-for-go/sdk/security/keyvault/azkeys@v1.3.0", SupportSignature, SupportPlanned},
		{"pkg:golang/github.com/thalesignite/crypto11@v1.2.5", SupportKEM, SupportNone},
	} {
		s, ok := l.Support(tt.purl, tt.kind)
		if !ok || s.Status != tt.want {
			t.Errorf("Support(%q) = %q, %v; want %q", tt.purl, s.Status, ok, tt.want)
		}
	}
}

// Every stored purl is found whatever its case, with or without a version.
func TestSupportIgnoresCase(t *testing.T) {
	l := DefaultLibraries()
	for _, e := range l.Entries() {
		for _, purl := range e.Purls {
			for _, spelled := range []string{strings.ToLower(purl), strings.ToUpper(purl[:4]) + purl[4:], strings.ToLower(purl) + "@1.0.0"} {
				// A purl shared by two libraries (C and C++ bindings) finds either; they agree.
				if got, ok := l.byPurl[strings.ToLower(purlBase(spelled))]; !ok || !sameSupport(got, &e) {
					t.Errorf("%s spelled %s does not find %s's support", purl, spelled, e.Library)
				}
			}
		}
	}
}

// Two entries whose purls differ only in case must agree, or the lookup is ambiguous.
func TestParseLibrariesRejectsCaseClashes(t *testing.T) {
	_, err := ParseLibraries([]byte(`
- library: go/a
  purls: ["pkg:golang/github.com/Acme/lib"]
  kem: { status: none, sources: ["https://example.org"] }
  signature: { status: none, sources: ["https://example.org"] }
  checked_at: 2026-11-12
- library: go/b
  purls: ["pkg:golang/github.com/acme/lib"]
  kem: { status: available, since: "1.0.0", apis: ["x"], sources: ["https://example.org"] }
  signature: { status: none, sources: ["https://example.org"] }
  checked_at: 2026-11-12
`))
	if err == nil {
		t.Error("two libraries sharing a purl in different case parsed without error")
	}
}

func TestDefaultTLSGroups(t *testing.T) {
	libs := DefaultLibraries()

	// A standard library has no purl; the lookup answers by library id, and
	// the newest row the version reaches wins.
	groups, ok := libs.DefaultTLSGroups("Go/Crypto", "1.25.3") // the id lookup is case-insensitive, like the purl one
	if !ok || groups[0] != "X25519MLKEM768" {
		t.Fatalf("go/crypto@1.25.3 = %v, %v; want the 1.24 row first-group X25519MLKEM768", groups, ok)
	}
	if groups, ok = libs.DefaultTLSGroups("go/crypto", "1.23.1"); !ok || groups[0] != "X25519Kyber768Draft00" {
		t.Fatalf("go/crypto@1.23.1 = %v, %v; want the 1.23 row", groups, ok)
	}
	// A version older than every row gets no answer: the data only speaks for
	// versions it can cite.
	if _, ok = libs.DefaultTLSGroups("go/crypto", "1.22.0"); ok {
		t.Fatal("go/crypto@1.22.0 answered; want no answer below the oldest row")
	}

	// By purl, version spelled with or without v, qualifiers ignored.
	if groups, ok = libs.DefaultTLSGroups("pkg:cargo/rustls@0.23.30", "0.23.30"); !ok || groups[0] != "X25519MLKEM768" {
		t.Fatalf("rustls@0.23.30 = %v, %v; want the 0.23.27 row", groups, ok)
	}
	if groups, ok = libs.DefaultTLSGroups("pkg:cargo/rustls", "0.23.25"); !ok || groups[len(groups)-1] != "X25519MLKEM768" {
		t.Fatalf("rustls@0.23.25 = %v, %v; want the 0.23.22 row, hybrid last", groups, ok)
	}

	// No entry, or an entry without rows, is a clean miss.
	if _, ok = libs.DefaultTLSGroups("pkg:cargo/does-not-exist", "1.0.0"); ok {
		t.Fatal("unknown purl answered")
	}
	if _, ok = libs.DefaultTLSGroups("pkg:cargo/ring", "0.17.0"); ok {
		t.Fatal("an entry without tls_default_groups rows answered")
	}

	// The returned slice is a copy: mutating it must not corrupt the data.
	groups, _ = libs.DefaultTLSGroups("go/crypto", "1.24.0")
	groups[0] = "mutated"
	if again, _ := libs.DefaultTLSGroups("go/crypto", "1.24.0"); again[0] != "X25519MLKEM768" {
		t.Fatal("DefaultTLSGroups returned its backing array")
	}
}

func TestTLSDefaultGroupsValidation(t *testing.T) {
	// The base entry must be valid on its own, or every case below fails for
	// an unrelated reason and this test gates nothing.
	base := `- library: t/l
  purls: [pkg:cargo/t]
  kem: {status: none, sources: ["https://x"]}
  signature: {status: none, sources: ["https://x"]}
  checked_at: 2026-01-01
  tls_default_groups:
%s`
	if _, err := ParseLibraries([]byte(fmt.Sprintf(base, "    - {since: \"1.0\", groups: [x25519], sources: [\"https://x\"]}\n"))); err != nil {
		t.Fatalf("the base entry itself does not parse (%v); every case below would fail for the wrong reason", err)
	}
	for name, c := range map[string]struct{ rows, want string }{
		"bad version":    {"    - {since: \"not-a-version\", groups: [x25519], sources: [\"https://x\"]}\n", "is not a version"},
		"no groups":      {"    - {since: \"1.0\", groups: [], sources: [\"https://x\"]}\n", "no groups"},
		"no sources":     {"    - {since: \"1.0\", groups: [x25519], sources: []}\n", "no sources"},
		"source not URL": {"    - {since: \"1.0\", groups: [x25519], sources: [\"not a url\"]}\n", "is not a URL"},
		"not descending": {"    - {since: \"1.0\", groups: [x25519], sources: [\"https://x\"]}\n    - {since: \"2.0\", groups: [x25519], sources: [\"https://x\"]}\n", "newest-first"},
		"equal since":    {"    - {since: \"1.0\", groups: [x25519], sources: [\"https://x\"]}\n    - {since: \"1.0.0\", groups: [x448], sources: [\"https://x\"]}\n", "newest-first"},
	} {
		_, err := ParseLibraries([]byte(fmt.Sprintf(base, c.rows)))
		if err == nil {
			t.Errorf("%s: parsed; want an error", name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, c.want)
		}
	}

	// Two libraries backed by one purl must agree on their default groups, or
	// the lookup by purl is ambiguous (last-write-wins).
	shared := `- library: t/a
  purls: [pkg:cargo/t]
  kem: {status: none, sources: ["https://x"]}
  signature: {status: none, sources: ["https://x"]}
  checked_at: 2026-01-01
  tls_default_groups:
    - {since: "1.0", groups: [x25519], sources: ["https://x"]}
- library: t/b
  purls: [pkg:cargo/t]
  kem: {status: none, sources: ["https://x"]}
  signature: {status: none, sources: ["https://x"]}
  checked_at: 2026-01-01
  tls_default_groups:
    - {since: "1.0", groups: [secp256r1], sources: ["https://x"]}
`
	if _, err := ParseLibraries([]byte(shared)); err == nil || !strings.Contains(err.Error(), "different support") {
		t.Errorf("shared purl with different tls_default_groups: err = %v; want a different-support error", err)
	}
}

func TestResolveTLSGroup(t *testing.T) {
	for _, c := range []struct{ name, family, kind string }{
		// The two context overrides: a TLS group is a key exchange, so the
		// curve names must not land in the dual-use EC family, and the ffdhe
		// groups must resolve at all.
		{"secp256r1", "ECDH", "key-agreement"},
		{"secp521r1", "ECDH", "key-agreement"},
		{"ffdhe2048", "DH", "key-agreement"},
		// Delegated: already correct on their own.
		{"x25519", "ECDH", "key-agreement"},
		{"X25519MLKEM768", "X25519MLKEM768", ""},
		{"X25519Kyber768Draft00", "X25519MLKEM768", ""},
	} {
		f, ok := ResolveTLSGroup(c.name)
		if !ok || f.Name != c.family || string(f.Kind) != c.kind {
			t.Errorf("ResolveTLSGroup(%q) = %s/%s, %v; want %s/%s", c.name, f.Name, f.Kind, ok, c.family, c.kind)
		}
	}
	if _, ok := ResolveTLSGroup("not-a-group"); ok {
		t.Error("an unknown spelling resolved; want a miss, never a guess")
	}
	if _, ok := ResolveTLSGroup("GC256A"); ok {
		t.Error("a GOST TLS group resolved; the dataset's GOST family is the symmetric one and must stay a miss")
	}
	// OpenSSL accepts several spellings of one group; they must agree.
	a, _ := ResolveTLSGroup("secp256r1")
	for _, alias := range []string{"prime256v1", "P-256"} {
		if f, ok := ResolveTLSGroup(alias); !ok || f.Name != a.Name {
			t.Errorf("ResolveTLSGroup(%q) = %s, %v; want the secp256r1 family (%s)", alias, f.Name, ok, a.Name)
		}
	}
	// The SM2 group: pinned as the KNOWN LIMITATION the map's comment
	// documents — kind stays dual because the dataset has no SM2
	// key-agreement family. When one exists, this pin makes the fix visible.
	if f, ok := ResolveTLSGroup("curveSM2"); !ok || f.Name != "SM2" || f.Kind != "dual" {
		t.Errorf("ResolveTLSGroup(curveSM2) = %s/%s, %v; the documented limitation moved", f.Name, f.Kind, ok)
	}
	if f, ok := ResolveTLSGroup("curveSM2MLKEM768"); !ok || string(f.PQCStatus) != "hybrid" {
		t.Errorf("ResolveTLSGroup(curveSM2MLKEM768) = %s/%s, %v; want the hybrid status", f.Name, f.PQCStatus, ok)
	}
	// Every group in every tls_default_groups row must resolve TO A FAMILY
	// WITH A STATUS: a row whose group the dataset cannot name, or names
	// with an empty verdict, would yield silent unassessed findings.
	for _, e := range DefaultLibraries().Entries() {
		for _, row := range e.TLSDefaultGroups {
			for _, g := range row.Groups {
				f, ok := ResolveTLSGroup(g)
				if !ok || f.Name == "" || f.PQCStatus == "" {
					t.Errorf("%s: tls_default_groups group %q resolves to %q/%q (ok=%v)", e.Library, g, f.Name, f.PQCStatus, ok)
				}
			}
		}
	}
}
