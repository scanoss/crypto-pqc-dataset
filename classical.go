// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// ClassicalStatus is a finding's classical security: whether attacks that
// need no quantum computer, or the authorities that track them, already rule
// it out. It is independent of PQCStatus: MD5 is NotApplicable to PQC and
// ClassicalBroken.
type ClassicalStatus string

// Classical statuses. A minor version may add statuses, so a consumer must
// handle a value it does not know.
const (
	// ClassicalBroken is an algorithm with a published practical attack on
	// the property it is used for. It must not be used.
	ClassicalBroken ClassicalStatus = "broken"
	// ClassicalDeprecated is an algorithm or size a cited authority disallows
	// or restricts to legacy use, or one a published attack limits to legacy,
	// low-volume use (a 64-bit block cipher).
	ClassicalDeprecated ClassicalStatus = "deprecated"
	// ClassicalAcceptable is an algorithm and size no rule rules out.
	ClassicalAcceptable ClassicalStatus = "acceptable"
	// ClassicalUnassessed is the answer when the dataset does not know the
	// algorithm, has no classical rule for it, or needs a fact the finding
	// does not carry (Missing says which). Never stored in the data.
	ClassicalUnassessed ClassicalStatus = "unassessed"
)

// storedClassical are the statuses a rule may give.
var storedClassical = map[ClassicalStatus]bool{ClassicalBroken: true, ClassicalDeprecated: true, ClassicalAcceptable: true, ClassicalUnassessed: false}

// classicalRank orders statuses from least to most severe. A cited deprecation
// ranks above unassessed: it is a fact about the finding, while an unassessed
// part only may be worse; Missing still says that something was not judged.
var classicalRank = map[ClassicalStatus]int{ClassicalAcceptable: 0, ClassicalUnassessed: 1, ClassicalDeprecated: 2, ClassicalBroken: 3}

// Citation is one source a classical status rests on.
type Citation struct {
	// Document names the source, such as "RFC 6151, Updated Security
	// Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms".
	Document string
	// Section is the part of the document that says so, such as "Sec. 2.1";
	// empty when the whole document is cited.
	Section string
	// URL is an https link to the document.
	URL string
}

// ClassicalAssessment is the classical security of one finding.
type ClassicalAssessment struct {
	Status ClassicalStatus
	// Family is the family whose rule decided Status (Classify's on a tie); empty when no family
	// is known or Component decided.
	Family string
	// Component is what decided Status when it is no family: a protocol
	// version ("TLS 1.0") or a suite property ("null-cipher"). Empty otherwise.
	Component string
	// Reason says why, in English.
	Reason string
	// Citations are set on ClassicalBroken and ClassicalDeprecated, and
	// never empty there.
	Citations []Citation
	// Missing lists the facts an algorithm in the finding needed and did not
	// have: key_bits, curve, or identity for a word that spells no known
	// algorithm. On an unassessed finding it says why; beside a deprecated
	// one it says the status is a lower bound.
	Missing []Fact
	// DatasetVersion is the Version that produced the assessment.
	DatasetVersion string
}

// classicalKeyed are the algorithmPrimitive values of a keyed or derivation
// use, in which a hash's collision resistance does not matter.
var classicalKeyed = map[string]bool{"mac": true, "kdf": true, "drbg": true}

// cipherModes are the block cipher modes a rule's modes may name.
var cipherModes = map[string]bool{
	"ECB": true, "CBC": true, "CFB": true, "CFB8": true, "OFB": true, "CTR": true, "GCM": true,
	"CCM": true, "XTS": true, "SIV": true, "OCB": true, "EAX": true, "KW": true, "KWP": true,
}

// ClassifyClassical gives a finding's classical security: the most severe algorithm its names
// (or, on a TLS finding, its entries) spell decides, and a missing fact is never guessed.
func ClassifyClassical(metadata map[string]string) (ClassicalAssessment, bool) {
	out := ClassicalAssessment{Status: ClassicalUnassessed, DatasetVersion: Version()}
	var (
		main      Family
		ok, known bool
		parts     []classicalPart
		pqcSource string
		asset     Asset
	)
	cl := mustClassical()
	if isTLSFinding(metadata) {
		tlsParts := readTLS(metadata)
		var from *tlsPart
		main, ok, from = classifyTLSParts(metadata, tlsParts)
		pqcSource = from.suiteSource(metadata["algorithmName"])
		parts, known = classicalTLS(tlsParts, metadata["algorithmName"])
		asset, _ = tlsAsset(metadata, tlsParts)
		ok = ok || known
	} else if main, ok = classifyFields(metadata); ok {
		parts = algorithmParts(metadata, cl)
		asset, _ = fieldsAsset(metadata)
	}
	if !ok {
		return out, false
	}
	facts := classicalFactsOf(metadata, &asset)
	worst, missing := cl.worstOf(parts, &facts, main.Name)
	if worst == nil {
		return out, true
	}
	out.Status, out.Family, out.Component, out.Reason, out.Missing = worst.status, worst.family, worst.component, worst.reason, missing
	if worst.source != "" {
		out.Reason += " (from " + worst.source + ")"
	}
	if pqcSource != "" && pqcSource != worst.source {
		out.Reason += "; the PQC family " + main.Name + " is from " + pqcSource
	}
	out.Citations = append([]Citation(nil), worst.citations...)
	return out, true
}

func classicalFactsOf(metadata map[string]string, asset *Asset) classicalFacts {
	facts := classicalFacts{asset: *asset, modes: modesOf(metadata)}
	for _, key := range curveFields {
		facts.curveStated = facts.curveStated || metadata[key] != ""
	}
	facts.sizeStated = metadata["keyLength"] != "" || metadata["materialSize"] != ""
	return facts
}

// classicalPart is one algorithm a name spells, or a word that spells none.
type classicalPart struct {
	family Family
	// run is the spelling the family was read from, such as "X25519".
	run string
	// unknown is a word that spells no algorithm, cipher mode or parameter.
	unknown string
	// component is a protocol version or a cipher suite marker, judged by
	// the rules that name it.
	component string
	keyed     bool
	// source names the cipher suite a TLS part was read from (see suiteSource).
	source string
	// selects marks a cipher-list entry that selects suites it does not name.
	selects bool
	// otherAsset marks a TLS part read from certificateAlgorithm or
	// signatureAlgorithm, which name other assets (see ownNames).
	otherAsset bool
}

// classicalFacts are the facts about a finding that are not in a part's own
// spelling.
type classicalFacts struct {
	asset Asset
	modes []string
	// curveStated and sizeStated report a curve or size field, whose
	// disagreement with a name AssetFromMetadata already settled.
	curveStated, sizeStated bool
}

// algorithmParts lists every algorithm the own names spell, falling back to
// a certificate's signature algorithm only when they spell none, as Classify
// does.
func algorithmParts(metadata map[string]string, cl *classicalData) []classicalPart {
	keyed := classicalKeyed[strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"]))]
	read := func(keys []string) []classicalPart {
		parts := make([]classicalPart, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, partsOfName(metadata[key], keyed, cl)...)
		}
		return parts
	}
	parts := read(ownNames)
	if slices.ContainsFunc(parts, func(p classicalPart) bool { return p.family.Name != "" }) {
		return parts
	}
	return read([]string{"certificateAlgorithm", "signatureAlgorithm"})
}

// partsOfName reads one name as classifyCompound does, longest run of words
// first, and also keeps the hashes, ciphers and unknown words it holds. A
// hash beside a keyed family in the same name is keyed.
func partsOfName(name string, keyed bool, cl *classicalData) []classicalPart {
	if name == "" {
		return nil
	}
	if strings.ContainsFunc(name, hiddenRune) {
		return []classicalPart{{unknown: name}}
	}
	var parts []classicalPart
	if f, ok := resolvePart(name); ok {
		parts = expandAlias(f, name)
	} else {
		parts = walkName(name)
	}
	for i := range parts {
		keyed = keyed || cl.keyedFamilies[parts[i].family.Name]
	}
	for i := range parts {
		parts[i].keyed = keyed
	}
	return parts
}

// partsOfSuite gives a cipher suite's components. Its hash is keyed: a suite
// uses it in HMAC or in the PRF or HKDF, never for collision resistance.
func partsOfSuite(suite []suitePart) []classicalPart {
	parts := make([]classicalPart, 0, len(suite))
	for i := range suite {
		parts = append(parts, classicalPart{family: suite[i].family, run: suite[i].run, component: suite[i].marker, keyed: true})
	}
	return parts
}

// walkName splits a compound name into the algorithms and unknown words it
// holds. A cipher mode, a padding and a number after an algorithm that takes
// a parameter are no part; any other word that spells nothing is.
func walkName(name string) []classicalPart {
	words := splitName(name)
	d := mustLoad()
	maxParts := max(d.maxParts, d.dhGroups.maxParts)
	var parts []classicalPart
	afterUnparameterised := false
	// prev is the run read just before words[i]; its parts start at prevAt.
	prev, prevAt := "", 0
	for i := 0; i < len(words); {
		j := min(len(words), i+maxParts)
		for ; j > i; j-- {
			run := strings.Join(words[i:j], "-")
			if f, ok := resolvePart(run); ok {
				prev, prevAt = run, len(parts)
				parts = append(parts, expandAlias(f, run)...)
				afterUnparameterised = !f.TakesParameter
				break
			}
		}
		if j > i {
			i = j
			continue
		}
		word := normalize(words[i])
		if prev != "" {
			// Read the misread stem as the family it is a prefix of, with the
			// rest of the word unknown, as if a separator stood there.
			if g, joined, ok := stemOfAnother(prev, parts[prevAt].family, word); ok {
				parts = append(parts[:prevAt], expandAlias(g, joined)...)
			}
		}
		switch {
		case ignorableParts[word]:
		case isNumber(word) && !afterUnparameterised:
		default:
			parts = append(parts, classicalPart{unknown: words[i]})
		}
		if !isNumber(word) {
			afterUnparameterised = false
		}
		prev = ""
		i++
	}
	return parts
}

// stemOfAnother gives the family run spells with the digits that start a digits-then-letters
// word, when that is another family's exact name that extends run: "SHA-256d".
func stemOfAnother(run string, f Family, word string) (Family, string, bool) {
	n := 0
	for n < len(word) && isDigit(word[n]) {
		n++
	}
	if n == 0 || n == len(word) || strings.ContainsFunc(word[n:], func(r rune) bool { return r >= '0' && r <= '9' }) {
		return Family{}, "", false
	}
	joined := run + "-" + word[:n]
	g, parameter, ok := Resolve(joined)
	return g, joined, ok && parameter == 0 && g.Name != f.Name && strings.HasPrefix(normalize(g.Name), normalize(run))
}

// resolvePart resolves a spelling to its family, or to DH when it names a
// finite-field group ("ffdhe2048", "diffie-hellman-group14-sha256").
func resolvePart(spelling string) (Family, bool) {
	if f, _, ok := Resolve(spelling); ok {
		return f, true
	}
	if _, ok := mustLoad().dhGroups.index[normalize(spelling)]; ok {
		f, _, found := Resolve("DH")
		return f, found
	}
	return Family{}, false
}

// expandAlias also gives the hash an HMAC alias spells: "HmacSHA1" is HMAC
// with SHA-1, and the SHA-1 must be judged.
func expandAlias(f Family, run string) []classicalPart {
	parts := []classicalPart{{family: f, run: run}}
	if token := normalize(run); f.Name == "HMAC" && len(token) > len("HMAC") {
		if h, _, ok := Resolve(token[len("HMAC"):]); ok && h.Name != f.Name {
			parts = append(parts, classicalPart{family: h, run: token[len("HMAC"):]})
		}
	}
	return parts
}

// modesOf lists the cipher modes the finding states, in algorithmMode or as
// a word of an own name ("AES/ECB/PKCS5Padding").
func modesOf(metadata map[string]string) []string {
	var modes []string
	if m := normalize(metadata["algorithmMode"]); cipherModes[m] {
		modes = append(modes, m)
	}
	for _, key := range ownNames {
		for _, w := range splitName(metadata[key]) {
			if m := normalize(w); cipherModes[m] {
				modes = append(modes, m)
			}
		}
	}
	return modes
}

// curve gives the curve of an algorithm part: the one AssetFromMetadata
// agreed on for its family, else, when no curve field is set, the one its
// own spelling names ("X25519", "secp256k1", the IKE group "DH19").
func (f *classicalFacts) curve(p *classicalPart) Curve {
	a, ok := f.factsOf(p)
	if ok && a.Curve.Name != "" {
		return a.Curve
	}
	if f.curveStated {
		return Curve{}
	}
	d := mustLoad()
	token := normalize(p.run)
	if i, found := d.curves.index[token]; found {
		return d.curves.rows[i].clone()
	}
	if name, found := ikeCurves[token]; found {
		c, _ := ResolveCurve(name)
		return c
	}
	return Curve{}
}

// keyBits gives the key size AssetFromMetadata agreed on for the part's
// family, else, when no size field is set, the modulus of the group its own
// spelling names; 0 when unknown.
func (f *classicalFacts) keyBits(p *classicalPart) int {
	a, ok := f.factsOf(p)
	if ok && a.KeyBits > 0 {
		return a.KeyBits
	}
	if f.sizeStated {
		return 0
	}
	if g, found := mustLoad().dhGroups.index[normalize(p.run)]; found && p.family.Name == "DH" {
		return mustLoad().dhGroups.rows[g].Bits
	}
	return 0
}

// factsOf finds the asset, or the one part of it, of the part's family; a
// part read from another asset's field has none of this asset's facts.
func (f *classicalFacts) factsOf(p *classicalPart) (*Asset, bool) {
	g := p.family
	if p.otherAsset {
		return nil, false
	}
	if f.asset.Family.Name == g.Name {
		return &f.asset, true
	}
	var found *Asset
	for i := range f.asset.Parts {
		if f.asset.Parts[i].Family.Name == g.Name {
			if found != nil {
				return nil, false
			}
			found = &f.asset.Parts[i]
		}
	}
	return found, found != nil
}

// classicalData is classical.yaml, validated.
type classicalData struct {
	Rules         []classicalRule
	keyedFamilies map[string]bool
}

// classicalVerdict is the status of one part.
type classicalVerdict struct {
	status    ClassicalStatus
	family    string
	component string
	reason    string
	citations []Citation
	missing   []Fact
	source    string
}

// worstOf judges every part and returns the most severe verdict, Classify's
// family on a tie, with the facts any part lacked.
func (cl *classicalData) worstOf(parts []classicalPart, facts *classicalFacts, mainFamily string) (worst *classicalVerdict, missing []Fact) {
	for i := range parts {
		v := cl.judge(&parts[i], facts)
		for _, f := range v.missing {
			if !slices.Contains(missing, f) {
				missing = append(missing, f)
			}
		}
		v.source = parts[i].source
		if worst == nil || v.beats(worst, mainFamily) {
			worst = &v
		}
	}
	return worst, missing
}

// beats reports a verdict more severe than w or, on a tie, of Classify's
// family; with no such family, a family beats a protocol or marker component.
func (v *classicalVerdict) beats(w *classicalVerdict, mainFamily string) bool {
	if r, s := classicalRank[v.status], classicalRank[w.status]; r != s {
		return r > s
	}
	if mainFamily != "" {
		return v.family == mainFamily && w.family != mainFamily
	}
	return v.family != "" && w.family == "" && w.component != ""
}

// judge runs the rules that name the part's family, in order; the first one
// whose conditions hold decides, and one that needs a missing fact makes the
// part unassessed.
func (cl *classicalData) judge(p *classicalPart, facts *classicalFacts) classicalVerdict {
	if p.component != "" {
		for i := range cl.Rules {
			if r := &cl.Rules[i]; slices.Contains(r.Protocols, p.component) || slices.Contains(r.Markers, p.component) {
				return classicalVerdict{status: r.Status, component: p.component, reason: r.Reason, citations: r.citations}
			}
		}
		return classicalVerdict{status: ClassicalUnassessed, component: p.component, reason: p.component + " has no classical assessment yet"}
	}
	if p.family.Name == "" {
		reason := fmt.Sprintf("%q spells no known algorithm", p.unknown)
		if p.selects {
			reason = fmt.Sprintf("%q selects cipher suites it does not name", p.unknown)
		}
		return classicalVerdict{status: ClassicalUnassessed, missing: []Fact{FactIdentity}, reason: reason}
	}
	for i := range cl.Rules {
		r := &cl.Rules[i]
		if !slices.Contains(r.Families, p.family.Name) {
			continue
		}
		missing, holds := r.conditions(p, facts)
		switch {
		case !holds:
			continue
		case len(missing) > 0:
			return classicalVerdict{status: ClassicalUnassessed, family: p.family.Name, reason: r.Reason, missing: missing}
		default:
			return classicalVerdict{status: r.Status, family: p.family.Name, reason: r.Reason, citations: r.citations}
		}
	}
	return classicalVerdict{status: ClassicalUnassessed, family: p.family.Name, reason: p.family.Name + " has no classical assessment yet"}
}

// classicalRule is one row of classical.yaml.
type classicalRule struct {
	Families     []string            `yaml:"families"`
	Protocols    []string            `yaml:"protocols"`
	Markers      []string            `yaml:"markers"`
	MinKeyBits   int                 `yaml:"min_key_bits"`
	MinCurveBits int                 `yaml:"min_curve_bits"`
	Modes        []string            `yaml:"modes"`
	Keyed        bool                `yaml:"keyed"`
	Status       ClassicalStatus     `yaml:"status"`
	Reason       string              `yaml:"reason"`
	Citations    []classicalCitation `yaml:"citations"`

	citations []Citation
}

type classicalCitation struct {
	Source  string `yaml:"source"`
	Section string `yaml:"section"`
}

type classicalSource struct {
	Document string `yaml:"document"`
	URL      string `yaml:"url"`
}

// conditions reports whether no condition fails, and which facts a
// condition needed and the finding lacks. A mode or a keyed use is never
// missing: a finding that does not state one has none to judge.
func (r *classicalRule) conditions(p *classicalPart, facts *classicalFacts) (missing []Fact, holds bool) {
	if len(r.Modes) > 0 && !slices.ContainsFunc(facts.modes, func(m string) bool { return slices.Contains(r.Modes, m) }) {
		return nil, false
	}
	if r.Keyed && !p.keyed {
		return nil, false
	}
	if r.MinKeyBits > 0 {
		switch bits := facts.keyBits(p); {
		case bits == 0:
			missing = append(missing, FactKeyBits)
		case bits < r.MinKeyBits:
			return nil, false
		}
	}
	if r.MinCurveBits > 0 {
		switch c := facts.curve(p); {
		case c.Bits == 0:
			missing = append(missing, FactCurve)
		case c.Bits < r.MinCurveBits:
			return nil, false
		}
	}
	return missing, true
}

func (r *classicalRule) unconditional() bool {
	return r.MinKeyBits == 0 && r.MinCurveBits == 0 && len(r.Modes) == 0 && !r.Keyed
}

type classicalFile struct {
	Sources       map[string]classicalSource `yaml:"sources"`
	KeyedFamilies []string                   `yaml:"keyed_families"`
	Rules         []classicalRule            `yaml:"rules"`
}

//go:embed classical.yaml
var classicalYAML []byte

var loadClassical = sync.OnceValues(func() (*classicalData, error) { return parseClassical(classicalYAML, mustLoad()) })

func mustClassical() *classicalData {
	cl, err := loadClassical()
	if err != nil {
		panic(err) // the data is embedded; a parse failure is a build defect
	}
	return cl
}

func parseClassical(b []byte, d *dataset) (*classicalData, error) {
	var file classicalFile
	decoder := yaml.NewDecoder(bytes.NewReader(b))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("pqcdataset: parse classical: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("pqcdataset: parse classical: more than one YAML document")
	}
	cl, err := file.header(d)
	if err != nil {
		return nil, fmt.Errorf("pqcdataset: classical %w", err)
	}
	used := map[string]bool{}
	for i := range cl.Rules {
		r := &cl.Rules[i]
		if err := r.validate(d, file.Sources, used); err != nil {
			return nil, fmt.Errorf("pqcdataset: classical rule %d: %w", i+1, err)
		}
		for j := range i {
			if cl.Rules[j].shadows(r) {
				return nil, fmt.Errorf("pqcdataset: classical rule %d never applies: rule %d already decides every family it names", i+1, j+1)
			}
		}
	}
	for key := range file.Sources {
		if !used[key] {
			return nil, fmt.Errorf("pqcdataset: classical source %q is cited by no rule", key)
		}
	}
	return cl, nil
}

// header validates the sources and the keyed families.
func (file *classicalFile) header(d *dataset) (*classicalData, error) {
	for key, s := range file.Sources {
		if u, err := url.Parse(s.URL); s.Document == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("source %q: a document and an https url are required", key)
		}
	}
	cl := &classicalData{Rules: file.Rules, keyedFamilies: map[string]bool{}}
	for _, name := range file.KeyedFamilies {
		if !isFamilyName(d, name) {
			return nil, fmt.Errorf("keyed_families: unknown family %q (use the family name, not an alias)", name)
		}
		cl.keyedFamilies[name] = true
	}
	return cl, nil
}

func isFamilyName(d *dataset, name string) bool {
	f, ok := d.index[normalize(name)]
	return ok && f.Name == name
}

func (r *classicalRule) validate(d *dataset, sources map[string]classicalSource, used map[string]bool) error {
	if err := r.validateShape(); err != nil {
		return err
	}
	if err := r.validateNames(d); err != nil {
		return err
	}
	for _, c := range r.Citations {
		s, ok := sources[c.Source]
		if !ok {
			return fmt.Errorf("unknown source %q", c.Source)
		}
		used[c.Source] = true
		r.citations = append(r.citations, Citation{Document: s.Document, Section: c.Section, URL: s.URL})
	}
	return nil
}

// validateShape checks that the rule names one kind of thing and has a
// stored status, a reason and the citations its status needs.
func (r *classicalRule) validateShape() error {
	named := 0
	for _, l := range [][]string{r.Families, r.Protocols, r.Markers} {
		if len(l) > 0 {
			named++
		}
	}
	switch {
	case named != 1:
		return fmt.Errorf("names no family, protocol or marker, or more than one of them")
	case len(r.Families) == 0 && !r.unconditional():
		return fmt.Errorf("a protocol or marker rule takes no conditions")
	case !storedClassical[r.Status]:
		return fmt.Errorf("invalid status %q (unassessed is never stored)", r.Status)
	case r.Reason == "":
		return fmt.Errorf("reason is required")
	case r.Status != ClassicalAcceptable && len(r.Citations) == 0:
		return fmt.Errorf("a %s rule needs a citation", r.Status)
	case r.MinKeyBits < 0 || r.MinCurveBits < 0:
		return fmt.Errorf("negative min_key_bits or min_curve_bits")
	}
	return nil
}

// validateNames checks every family, protocol, marker and mode the rule names.
func (r *classicalRule) validateNames(d *dataset) error {
	for _, name := range r.Families {
		if !isFamilyName(d, name) {
			return fmt.Errorf("unknown family %q (use the family name, not an alias)", name)
		}
	}
	t := mustTLS()
	for _, name := range r.Protocols {
		if !slices.Contains(t.protocolNames, name) {
			return fmt.Errorf("unknown protocol %q (use the name in tls.yaml)", name)
		}
	}
	for _, name := range r.Markers {
		if !t.markers[name] {
			return fmt.Errorf("unknown marker %q", name)
		}
	}
	for _, m := range r.Modes {
		if !cipherModes[m] {
			return fmt.Errorf("unknown cipher mode %q", m)
		}
	}
	return nil
}

// shadows reports whether r, being unconditional, decides every family the
// later rule other names.
func (r *classicalRule) shadows(other *classicalRule) bool {
	if !r.unconditional() {
		return false
	}
	covers := func(mine, theirs []string) bool {
		for _, name := range theirs {
			if !slices.Contains(mine, name) {
				return false
			}
		}
		return true
	}
	return covers(r.Families, other.Families) && covers(r.Protocols, other.Protocols) && covers(r.Markers, other.Markers)
}
