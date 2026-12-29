// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// tlsFile is the tls.yaml format.
type tlsFile struct {
	CipherSuites suiteVocabulary `yaml:"cipher_suites"`
	Protocols    []tlsProtocol   `yaml:"protocols"`
}

type suiteVocabulary struct {
	Prefixes           []string    `yaml:"prefixes"`
	Endings            []string    `yaml:"endings"`
	ProtocolTypes      []string    `yaml:"protocol_types"`
	DefaultKeyExchange string      `yaml:"default_key_exchange"`
	KeyTransportMarker string      `yaml:"key_transport_marker"`
	OpenSSLCiphers     []string    `yaml:"openssl_ciphers"`
	KeyedCiphers       []string    `yaml:"keyed_ciphers"`
	OpenSSLMACs        []string    `yaml:"openssl_macs"`
	KeyExchangeWords   []string    `yaml:"key_exchange_words"`
	MACs               []string    `yaml:"macs"`
	Ignored            []string    `yaml:"ignored"`
	OpenSSLModes       []string    `yaml:"openssl_modes"`
	NotComponents      []string    `yaml:"not_components"`
	Markers            []string    `yaml:"markers"`
	Words              []suiteWord `yaml:"words"`
	KeyExchanges       []string    `yaml:"key_exchanges"`
	Keywords           []suiteWord `yaml:"keywords"`
}

type suiteWord struct {
	Spelling string   `yaml:"spelling"`
	Families []string `yaml:"families"`
	Markers  []string `yaml:"markers"`
}

type tlsProtocol struct {
	Name      string   `yaml:"name"`
	Spellings []string `yaml:"spellings"`
}

// tlsData is tls.yaml, validated and indexed on normalized spellings.
type tlsData struct {
	prefixes, endings, protocolTypes, keyExchangeWords, ignored, markers map[string]bool
	opensslCiphers, opensslMACs, macs, keyedCiphers                      map[string]bool
	opensslModes, notComponents                                          map[string]bool
	defaultKeyExchange                                                   Family
	keyTransportMarker                                                   string
	words                                                                map[string]suiteWord
	maxWords                                                             int
	protocols                                                            map[string]string
	protocolNames                                                        []string

	// keywords are indexed as spelled: OpenSSL keywords are case-sensitive.
	keywords     map[string]suiteWord
	keyExchanges map[string]bool
}

// suitePart is one component of a cipher suite name: a family, or a marker
// for a property that is no family (NULL encryption, export strength).
type suitePart struct {
	family Family
	marker string
	run    string
}

//go:embed tls.yaml
var tlsYAML []byte

var loadTLS = sync.OnceValues(func() (*tlsData, error) { return parseTLS(tlsYAML, mustLoad()) })

func mustTLS() *tlsData {
	t, err := loadTLS()
	if err != nil {
		panic(err) // the data is embedded; a parse failure is a build defect
	}
	return t
}

func parseTLS(b []byte, d *dataset) (*tlsData, error) {
	file, err := decodeTLS(b)
	if err != nil {
		return nil, err
	}
	v := file.CipherSuites
	t := &tlsData{
		prefixes: normalizedSet(v.Prefixes), endings: normalizedSet(v.Endings), keyExchangeWords: normalizedSet(v.KeyExchangeWords), opensslCiphers: upperSet(v.OpenSSLCiphers), keyedCiphers: upperSet(v.KeyedCiphers), opensslMACs: upperSet(v.OpenSSLMACs), ignored: normalizedSet(v.Ignored),
		protocolTypes: normalizedSet(v.ProtocolTypes), opensslModes: normalizedSet(v.OpenSSLModes), markers: map[string]bool{}, words: map[string]suiteWord{}, protocols: map[string]string{},
	}
	if len(t.prefixes) == 0 || len(t.endings) == 0 || len(t.protocolTypes) == 0 {
		return nil, fmt.Errorf("pqcdataset: tls: prefixes, endings and protocol_types are required")
	}
	if t.macs, err = familySet(d, "macs", v.MACs); err != nil {
		return nil, err
	}
	if t.notComponents, err = familySet(d, "not_components", v.NotComponents); err != nil {
		return nil, err
	}
	for _, m := range v.Markers {
		t.markers[m] = true
	}
	if !isFamilyName(d, v.DefaultKeyExchange) {
		return nil, fmt.Errorf("pqcdataset: tls: default_key_exchange: unknown family %q", v.DefaultKeyExchange)
	}
	t.defaultKeyExchange = d.index[normalize(v.DefaultKeyExchange)].clone()
	for _, w := range v.Words {
		if err := t.addWord(d, w); err != nil {
			return nil, err
		}
	}
	if err := t.addKeywords(d, &v); err != nil {
		return nil, err
	}
	for _, p := range file.Protocols {
		if err := t.addProtocol(p); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// decodeTLS reads the single tls.yaml document, rejecting unknown keys.
func decodeTLS(b []byte) (tlsFile, error) {
	var file tlsFile
	decoder := yaml.NewDecoder(bytes.NewReader(b))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return tlsFile{}, fmt.Errorf("pqcdataset: parse tls: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return tlsFile{}, fmt.Errorf("pqcdataset: parse tls: more than one YAML document")
	}
	return file, nil
}

func normalizedSet(words []string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[normalize(w)] = true
	}
	return m
}

func upperSet(words []string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[strings.ToUpper(w)] = true
	}
	return m
}

// familySet indexes family names, each of which must be a dataset family.
func familySet(d *dataset, key string, names []string) (map[string]bool, error) {
	m := map[string]bool{}
	for _, f := range names {
		if !isFamilyName(d, f) {
			return nil, fmt.Errorf("pqcdataset: tls: %s: unknown family %q", key, f)
		}
		m[f] = true
	}
	return m, nil
}

// addKeywords indexes the cipher-string keywords, the key-exchange families
// and the key transport marker.
func (t *tlsData) addKeywords(d *dataset, v *suiteVocabulary) (err error) {
	if t.keyExchanges, err = familySet(d, "key_exchanges", v.KeyExchanges); err != nil {
		return err
	}
	if v.KeyTransportMarker != "" && !t.markers[v.KeyTransportMarker] {
		return fmt.Errorf("pqcdataset: tls: key_transport_marker: unknown marker %q", v.KeyTransportMarker)
	}
	t.keyTransportMarker = v.KeyTransportMarker
	t.keywords = map[string]suiteWord{}
	for _, w := range v.Keywords {
		if err := t.addKeyword(d, w); err != nil {
			return err
		}
	}
	return nil
}

// addKeyword indexes one cipher-string keyword, rejecting an empty, duplicate
// or unknown one.
func (t *tlsData) addKeyword(d *dataset, w suiteWord) error {
	if _, dup := t.keywords[w.Spelling]; dup || w.Spelling == "" {
		return fmt.Errorf("pqcdataset: tls: keyword %q is empty or listed twice", w.Spelling)
	}
	for _, f := range w.Families {
		if !isFamilyName(d, f) {
			return fmt.Errorf("pqcdataset: tls: keyword %q: unknown family %q", w.Spelling, f)
		}
	}
	for _, m := range w.Markers {
		if !t.markers[m] {
			return fmt.Errorf("pqcdataset: tls: keyword %q: unknown marker %q", w.Spelling, m)
		}
	}
	t.keywords[w.Spelling] = w
	return nil
}

// addWord indexes one suite word, rejecting an empty, duplicate or unknown one.
func (t *tlsData) addWord(d *dataset, w suiteWord) error {
	token := normalize(w.Spelling)
	switch _, dup := t.words[token]; {
	case token == "":
		return fmt.Errorf("pqcdataset: tls: word %q has no letters or digits", w.Spelling)
	case dup:
		return fmt.Errorf("pqcdataset: tls: word %q is listed twice", w.Spelling)
	}
	for _, f := range w.Families {
		if !isFamilyName(d, f) {
			return fmt.Errorf("pqcdataset: tls: word %q: unknown family %q (use the family name, not an alias)", w.Spelling, f)
		}
	}
	for _, m := range w.Markers {
		if !t.markers[m] {
			return fmt.Errorf("pqcdataset: tls: word %q: unknown marker %q", w.Spelling, m)
		}
	}
	t.words[token] = w
	t.maxWords = max(t.maxWords, len(strings.Split(w.Spelling, "-")))
	return nil
}

// addProtocol indexes a protocol version's name and spellings; a spelling may
// name one version only.
func (t *tlsData) addProtocol(p tlsProtocol) error {
	if p.Name == "" || len(p.Spellings) == 0 {
		return fmt.Errorf("pqcdataset: tls: a protocol needs a name and spellings")
	}
	t.protocolNames = append(t.protocolNames, p.Name)
	for _, s := range append([]string{p.Name}, p.Spellings...) {
		token := normalize(s)
		if prev, dup := t.protocols[token]; dup && prev != p.Name {
			return fmt.Errorf("pqcdataset: tls: %q spells both %s and %s", s, prev, p.Name)
		}
		t.protocols[token] = p.Name
	}
	return nil
}

var (
	ianaSuite    = regexp.MustCompile(`^[A-Za-z0-9]+(_[A-Za-z0-9]+)+$`)
	opensslSuite = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)+$`)
)

// parseSuite reads an IANA name anywhere and an OpenSSL name only in a TLS
// context; a whole-suite shape check keeps cipher-string keywords out.
func (t *tlsData) parseSuite(name string, tlsContext bool) ([]suitePart, bool) {
	var words []string
	openssl := false
	switch {
	case ianaSuite.MatchString(name):
		words = strings.Split(name, "_")
		if !t.prefixes[normalize(words[0])] {
			return nil, false
		}
		words = words[1:]
		if len(words) < 2 {
			return nil, false // a suite names a cipher and a MAC or hash
		}
	case tlsContext && opensslSuite.MatchString(name):
		words, openssl = strings.Split(name, "-"), true
	default:
		return nil, false
	}
	if !t.endsLikeASuite(name) {
		return nil, false
	}
	parts, ok := t.walk(words, openssl)
	if !ok || !slices.ContainsFunc(parts, t.isCipher) {
		return nil, false
	}
	if openssl {
		if slices.ContainsFunc(parts, func(p suitePart) bool { return !t.opensslSpelling(p) }) {
			return nil, false
		}
		if !t.startsWithKeyExchange(words[0], parts) {
			if slices.ContainsFunc(parts, func(p suitePart) bool { return t.isCipher(p) && t.keyedCiphers[strings.ToUpper(p.run)] }) {
				return nil, false
			}
			parts = append([]suitePart{{family: t.defaultKeyExchange, run: t.defaultKeyExchange.Name}}, parts...)
		}
	}
	return t.markKeyTransport(parts), true
}

// markKeyTransport marks a key exchange of default_key_exchange alone; the
// marker goes last, so on a tie the suite's named cipher or MAC still decides.
func (t *tlsData) markKeyTransport(parts []suitePart) []suitePart {
	if t.keyTransportMarker == "" || parts[0].family.Name != t.defaultKeyExchange.Name {
		return parts
	}
	for i := 1; i < len(parts) && !t.isCipher(parts[i]); i++ {
		if parts[i].family.Name != "" && parts[i].family.PQCStatus != NotApplicable {
			return parts
		}
	}
	return append(parts, suitePart{marker: t.keyTransportMarker, run: parts[0].run})
}

// opensslSpelling reports a cipher or MAC spelled as OpenSSL spells its own
// ("AES128", "SHA256"): only then does a missing key exchange mean RSA.
func (t *tlsData) opensslSpelling(p suitePart) bool {
	switch run := strings.ToUpper(p.run); {
	case t.isCipher(p):
		return t.opensslCiphers[run]
	case p.family.Name != "" && t.macs[p.family.Name]:
		return t.opensslMACs[run]
	}
	return true
}

// isCipher reports a bulk cipher component: a symmetric family that is no
// MAC hash, or NULL encryption.
func (t *tlsData) isCipher(p suitePart) bool {
	return p.marker == "null-cipher" || (p.family.Name != "" && p.family.PQCStatus == NotApplicable && !t.macs[p.family.Name])
}

// startsWithKeyExchange reports an OpenSSL name that opens with its key
// exchange: a key-exchange word, or a public-key family before any cipher.
func (t *tlsData) startsWithKeyExchange(first string, parts []suitePart) bool {
	if t.keyExchangeWords[normalize(first)] {
		return true
	}
	for i := range parts {
		if parts[i].family.Name != "" {
			return parts[i].family.PQCStatus != NotApplicable
		}
	}
	return false
}

func (t *tlsData) endsLikeASuite(name string) bool {
	token := normalize(name)
	for e := range t.endings {
		if strings.HasSuffix(token, e) {
			return true
		}
	}
	return false
}

// walk resolves each run of words, longest first; any word that is no
// component makes the name no suite, so a fragment is never read as one.
func (t *tlsData) walk(words []string, openssl bool) (parts []suitePart, ok bool) {
	maxRun := max(t.maxWords, mustLoad().maxParts)
	for i := 0; i < len(words); {
		found, next, ok := t.longestRun(words, i, maxRun)
		if !ok {
			return nil, false
		}
		if next > i {
			parts = append(parts, found...)
			i = next
			continue
		}
		w := normalize(words[i])
		switch {
		case openssl && !t.opensslModes[w]:
			return nil, false
		case !openssl && !t.ignored[w] && !ignorableParts[w] && !isNumber(w):
			return nil, false
		}
		i++
	}
	return parts, true
}

// longestRun resolves the longest run of words from i; next is i when none
// resolves, and ok is false for a family that is no suite component.
func (t *tlsData) longestRun(words []string, i, maxRun int) (parts []suitePart, next int, ok bool) {
	for j := min(len(words), i+maxRun); j > i; j-- {
		run := strings.Join(words[i:j], "-")
		if w, found := t.words[normalize(run)]; found {
			for _, name := range w.Families {
				f, _, _ := Resolve(name)
				parts = append(parts, suitePart{family: f, run: run})
			}
			for _, m := range w.Markers {
				parts = append(parts, suitePart{marker: m, run: run})
			}
			return parts, j, true
		}
		if f, _, found := Resolve(run); found {
			if t.notComponents[f.Name] {
				return nil, i, false
			}
			return []suitePart{{family: f, run: run}}, j, true
		}
	}
	return nil, i, true
}

// IsTLSSuite reports whether name is a whole IANA or OpenSSL cipher suite
// (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ECDHE-RSA-AES128-GCM-SHA256), not a fragment.
func IsTLSSuite(name string) bool {
	_, ok := mustTLS().parseSuite(strings.TrimSpace(name), true)
	return ok
}
