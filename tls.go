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
	words                                                                map[string]suiteWord
	maxWords                                                             int
	protocols                                                            map[string]string
	protocolNames                                                        []string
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
	var file tlsFile
	decoder := yaml.NewDecoder(bytes.NewReader(b))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("pqcdataset: parse tls: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("pqcdataset: parse tls: more than one YAML document")
	}
	v := file.CipherSuites
	set := func(words []string) map[string]bool {
		m := map[string]bool{}
		for _, w := range words {
			m[normalize(w)] = true
		}
		return m
	}
	upper := func(words []string) map[string]bool {
		m := map[string]bool{}
		for _, w := range words {
			m[strings.ToUpper(w)] = true
		}
		return m
	}
	t := &tlsData{
		prefixes: set(v.Prefixes), endings: set(v.Endings), keyExchangeWords: set(v.KeyExchangeWords), opensslCiphers: upper(v.OpenSSLCiphers), keyedCiphers: upper(v.KeyedCiphers), opensslMACs: upper(v.OpenSSLMACs), macs: map[string]bool{}, ignored: set(v.Ignored),
		protocolTypes: set(v.ProtocolTypes), opensslModes: set(v.OpenSSLModes), notComponents: map[string]bool{}, markers: map[string]bool{}, words: map[string]suiteWord{}, protocols: map[string]string{},
	}
	if len(t.prefixes) == 0 || len(t.endings) == 0 || len(t.protocolTypes) == 0 {
		return nil, fmt.Errorf("pqcdataset: tls: prefixes, endings and protocol_types are required")
	}
	for _, f := range v.MACs {
		if !isFamilyName(d, f) {
			return nil, fmt.Errorf("pqcdataset: tls: macs: unknown family %q", f)
		}
		t.macs[f] = true
	}
	for _, f := range v.NotComponents {
		if !isFamilyName(d, f) {
			return nil, fmt.Errorf("pqcdataset: tls: not_components: unknown family %q", f)
		}
		t.notComponents[f] = true
	}
	for _, m := range v.Markers {
		t.markers[m] = true
	}
	if !isFamilyName(d, v.DefaultKeyExchange) {
		return nil, fmt.Errorf("pqcdataset: tls: default_key_exchange: unknown family %q", v.DefaultKeyExchange)
	}
	t.defaultKeyExchange = d.index[normalize(v.DefaultKeyExchange)].clone()
	for _, w := range v.Words {
		token := normalize(w.Spelling)
		switch _, dup := t.words[token]; {
		case token == "":
			return nil, fmt.Errorf("pqcdataset: tls: word %q has no letters or digits", w.Spelling)
		case dup:
			return nil, fmt.Errorf("pqcdataset: tls: word %q is listed twice", w.Spelling)
		}
		for _, f := range w.Families {
			if !isFamilyName(d, f) {
				return nil, fmt.Errorf("pqcdataset: tls: word %q: unknown family %q (use the family name, not an alias)", w.Spelling, f)
			}
		}
		for _, m := range w.Markers {
			if !t.markers[m] {
				return nil, fmt.Errorf("pqcdataset: tls: word %q: unknown marker %q", w.Spelling, m)
			}
		}
		t.words[token] = w
		t.maxWords = max(t.maxWords, len(strings.Split(w.Spelling, "-")))
	}
	for _, p := range file.Protocols {
		if p.Name == "" || len(p.Spellings) == 0 {
			return nil, fmt.Errorf("pqcdataset: tls: a protocol needs a name and spellings")
		}
		t.protocolNames = append(t.protocolNames, p.Name)
		for _, s := range append([]string{p.Name}, p.Spellings...) {
			token := normalize(s)
			if prev, dup := t.protocols[token]; dup && prev != p.Name {
				return nil, fmt.Errorf("pqcdataset: tls: %q spells both %s and %s", s, prev, p.Name)
			}
			t.protocols[token] = p.Name
		}
	}
	return t, nil
}

var (
	ianaSuite    = regexp.MustCompile(`^[A-Za-z0-9]+(_[A-Za-z0-9]+)+$`)
	opensslSuite = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)+$`)
)

// suiteOf reads the finding's cipher suite, from algorithmName or
// protocolCipherSuites, when one parses as a whole, and the key it came from.
func suiteOf(metadata map[string]string) ([]suitePart, string, bool) {
	t := mustTLS()
	tlsContext := metadata["protocolCipherSuites"] != "" || t.protocolTypes[normalize(metadata["protocolType"])]
	for _, key := range []string{"algorithmName", "protocolCipherSuites"} {
		if parts, ok := t.parseSuite(strings.TrimSpace(metadata[key]), tlsContext); ok {
			return parts, key, true
		}
	}
	return nil, "", false
}

// parseSuite reads an IANA name (TLS_ prefix, underscores) anywhere, and an
// OpenSSL name (hyphens) only in a TLS context. Every word must be a
// component, the name must end with a MAC, hash or AEAD word, and it must
// name a cipher, so a cipher-string keyword is never a suite.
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
	return parts, true
}

// opensslSpelling reports a cipher or MAC component spelled as OpenSSL
// spells its own ("AES128", "DES-CBC3", "SHA256"), compared case-insensitively
// with the hyphens kept.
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
	for _, p := range parts {
		if p.family.Name != "" {
			return p.family.PQCStatus != NotApplicable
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

// walk resolves each run of words, longest first: a suite word, then a family
// spelling. In an IANA name a cipher mode, an ignored word and a number (a
// key size) are no component; an OpenSSL name glues the size to its cipher
// ("AES128") and allows only its own modes. Any other word, or a family that
// is no suite component, makes the name no suite.
func (t *tlsData) walk(words []string, openssl bool) (parts []suitePart, ok bool) {
	maxRun := max(t.maxWords, mustLoad().maxParts)
	for i := 0; i < len(words); {
		j := min(len(words), i+maxRun)
		for ; j > i; j-- {
			run := strings.Join(words[i:j], "-")
			if w, found := t.words[normalize(run)]; found {
				for _, name := range w.Families {
					f, _, _ := Resolve(name)
					parts = append(parts, suitePart{family: f, run: run})
				}
				for _, m := range w.Markers {
					parts = append(parts, suitePart{marker: m, run: run})
				}
				break
			}
			if f, _, found := Resolve(run); found {
				if t.notComponents[f.Name] {
					return nil, false
				}
				parts = append(parts, suitePart{family: f, run: run})
				break
			}
		}
		if j > i {
			i = j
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

// classifySuite judges a suite by its riskiest component, as a compound name.
func classifySuite(parts []suitePart) (Family, bool) {
	var found []Family
	for _, p := range parts {
		if p.family.Name != "" {
			found = append(found, p.family)
		}
	}
	return combine(found, false)
}

// protocolsOf lists the TLS or SSL protocol versions the finding states, in
// algorithmName, protocolVersion, or protocolType and protocolVersion together.
func protocolsOf(metadata map[string]string) []string {
	if negated(metadata) {
		return nil
	}
	t := mustTLS()
	var out []string
	spellings := []string{metadata["algorithmName"], metadata["protocolVersion"]}
	if metadata["protocolType"] != "" && metadata["protocolVersion"] != "" {
		spellings = append(spellings, metadata["protocolType"]+"v"+metadata["protocolVersion"])
	}
	for _, s := range spellings {
		if name, ok := t.protocols[normalize(s)]; ok && s != "" && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// negated reports a finding whose name is switched off, as "!SSLv3" or "-RC4"
// in a cipher or protocol list: it names what is not in use.
func negated(metadata map[string]string) bool {
	for _, key := range []string{"algorithmName", "protocolVersion", "protocolCipherSuites"} {
		if v := strings.TrimSpace(metadata[key]); strings.HasPrefix(v, "!") || strings.HasPrefix(v, "-") {
			return true
		}
	}
	return false
}

// IsTLSSuite reports whether name parses as a whole cipher suite, IANA
// (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) or OpenSSL (ECDHE-RSA-AES128-GCM-SHA256).
// A fragment such as ECDHE-RSA is not one.
func IsTLSSuite(name string) bool {
	_, ok := mustTLS().parseSuite(strings.TrimSpace(name), true)
	return ok
}
