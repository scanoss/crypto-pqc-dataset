// Copyright (c) 2026 SCANOSS
// SPDX-License-Identifier: MIT

package pqcdataset

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A TLS finding is read once, by readTLS, into parts that Classify,
// ClassifyClassical and AssetFromMetadata all judge.

// tlsFields are the fields readTLS reads, in the order a tie is decided.
var tlsFields = append(slices.Clone(familySources), "protocolCipherSuites", "protocolVersion")

// ffdheGroups are the TLS finite-field groups (RFC 7919), a spelling only TLS uses.
var ffdheGroups = map[string]bool{"ffdhe2048": true, "ffdhe3072": true, "ffdhe4096": true, "ffdhe6144": true, "ffdhe8192": true}

// pqcRank orders PQC statuses from least to most favorable: a TLS finding is
// as good as its worst part.
var pqcRank = map[Status]int{Vulnerable: 0, Unassessed: 1, Hybrid: 2, Safe: 3, NotApplicable: 4}

// isTLSFinding reports a protocolType of tls, ssl or dtls or, with none, a
// cipher list, a protocol version, an IANA suite or an ffdhe key agreement.
func isTLSFinding(metadata map[string]string) bool {
	t := mustTLS()
	if protocol := normalize(metadata["protocolType"]); protocol != "" {
		return t.protocolTypes[protocol]
	}
	if strings.TrimSpace(metadata["protocolCipherSuites"]) != "" {
		return true
	}
	keyAgreement := strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"])) == primitiveKeyAgree
	spellsTLS := func(entry string) bool {
		e := strings.TrimLeft(entry, "!-")
		_, suite := t.parseSuite(e, false)
		return suite || t.isProtocol(e) || (keyAgreement && ffdheGroups[strings.ToLower(e)])
	}
	names := fieldEntries("algorithmName", metadata["algorithmName"])
	if versionIsWord("algorithmName", metadata["algorithmName"]) {
		names = slices.DeleteFunc(names, t.isProtocol)
	}
	return slices.ContainsFunc(names, spellsTLS) ||
		slices.ContainsFunc(fieldEntries("protocolVersion", metadata["protocolVersion"]), t.isProtocol)
}

func (t *tlsData) isProtocol(entry string) bool {
	_, ok := t.version(entry)
	return ok
}

// version gives the protocol version an entry spells; "TLS 1.2", a label and a
// number fieldEntries kept together, is read as "TLSv1.2".
func (t *tlsData) version(entry string) (string, bool) {
	if label, number, ok := strings.Cut(entry, " "); ok {
		entry = label + "v" + number
	}
	name, ok := t.protocols[normalize(entry)]
	return name, ok
}

// listEntries splits a field the one way every TLS field is split. List
// punctuation from code ("['A', 'B']", "[]uint16{tls.A, tls.B}") is no part of an entry.
func listEntries(v string) []string {
	entries := strings.FieldsFunc(strings.ReplaceAll(v, "[]uint16", " "), isListSeparator)
	out := entries[:0]
	for _, e := range entries {
		if e = strings.TrimPrefix(e, "tls."); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// fieldEntries is listEntries, but a version joined to other words by spaces alone is no version in
// algorithmName; a punctuated list keeps its versions. "TLS 1.2" stays one entry: "TLS 1 PRF" is not TLS 1.0.
func fieldEntries(field, v string) []string {
	switch field {
	case "protocolVersion":
		return versionEntries(v)
	case "algorithmName":
		if label, number, ok := strings.Cut(strings.TrimSpace(v), " "); ok && isVersionLabel(label) && isVersionNumber(strings.TrimSpace(number)) {
			return []string{label + " " + strings.TrimSpace(number)}
		}
	}
	return listEntries(v)
}

// versionIsWord reports a field whose version entries are no versions: an
// algorithmName of words joined by spaces alone ("TLS1.2 PRF").
func versionIsWord(field, v string) bool {
	return field == "algorithmName" && !strings.ContainsFunc(v, isListPunctuation) && len(fieldEntries(field, v)) > 1
}

func isVersionLabel(s string) bool {
	return !strings.ContainsFunc(s, isListSeparator) && mustTLS().protocolTypes[normalize(s)]
}

// versionEntries is listEntries, joining a protocol label and the bare number
// a space after it into one entry.
func versionEntries(v string) []string {
	v = strings.ReplaceAll(v, "[]uint16", " ")
	var out []string
	spaceOnly := false // only whitespace since the last entry
	for i := 0; i < len(v); {
		r, size := utf8.DecodeRuneInString(v[i:])
		if isListSeparator(r) {
			spaceOnly = spaceOnly && unicode.IsSpace(r)
			i += size
			continue
		}
		j := strings.IndexFunc(v[i:], isListSeparator)
		if j < 0 {
			j = len(v) - i
		}
		e := strings.TrimPrefix(v[i:i+j], "tls.")
		i += j
		switch n := len(out); {
		case e == "":
		case n > 0 && spaceOnly && isVersionNumber(e) && isVersionLabel(out[n-1]):
			out[n-1] += " " + e
		default:
			out = append(out, e)
		}
		spaceOnly = true
	}
	return out
}

// isVersionNumber reports a bare version number ("3", "1.2").
func isVersionNumber(s string) bool {
	major, minor, dot := strings.Cut(s, ".")
	return major != "" && isNumber(major) && (!dot || minor != "" && isNumber(minor))
}

func isListSeparator(r rune) bool {
	return isListPunctuation(r) || unicode.IsSpace(r)
}

// isListPunctuation reports a separator that makes a value a list, not words.
func isListPunctuation(r rune) bool {
	return strings.ContainsRune(":,;[]{}'\"", r)
}

// tlsPart is one entry of one field of a TLS finding and what it is.
type tlsPart struct {
	field, spelling string
	reading         tlsReading
}

// tlsReading is what a part is: one of the reading types below.
type tlsReading interface{ isTLSReading() }

// algorithmReading is an algorithm name and its parts; selects marks a
// cipher-list entry that is no whole suite ("RC4"), never better than unassessed.
type algorithmReading struct {
	parts   []classicalPart
	selects bool
}

// suiteReading is a whole cipher suite, its components and markers;
// noKeyExchange marks a TLS 1.3 suite, which leaves the key exchange to the groups.
type suiteReading struct {
	components    []suitePart
	noKeyExchange bool
}

// versionReading is a TLS or SSL protocol version, by its tls.yaml name.
type versionReading struct{ name string }

// switchedOffReading is a "!" or "-" entry: named as not in use, so never judged.
type switchedOffReading struct{}

// protocolLabelReading is the protocol's own name ("TLS"), which names no
// algorithm, so it is never judged.
type protocolLabelReading struct{}

// unknownReading is an entry that spells nothing known ("HIGH", "DEFAULT").
type unknownReading struct{}

func (algorithmReading) isTLSReading()     {}
func (suiteReading) isTLSReading()         {}
func (versionReading) isTLSReading()       {}
func (switchedOffReading) isTLSReading()   {}
func (protocolLabelReading) isTLSReading() {}
func (unknownReading) isTLSReading()       {}

// readTLS reads every TLS field into parts, in tlsFields order, each split by
// fieldEntries; an entry is read the same way whatever field holds it.
func readTLS(metadata map[string]string) []tlsPart {
	keyed := classicalKeyed[strings.ToLower(strings.TrimSpace(metadata["algorithmPrimitive"]))]
	var protocols []string
	for _, field := range []string{"protocolName", "protocolType"} {
		if v := strings.TrimSpace(metadata[field]); mustTLS().protocolTypes[normalize(v)] {
			protocols = append(protocols, v)
		}
	}
	protocols = append(protocols, "tls")
	var parts []tlsPart
	for _, field := range tlsFields {
		wordy := versionIsWord(field, metadata[field])
		for _, entry := range fieldEntries(field, metadata[field]) {
			reading := readEntry(entry, field, protocols, keyed)
			if _, version := reading.(versionReading); version && wordy {
				reading = unknownReading{} // never better than unassessed, with identity missing
			}
			parts = append(parts, tlsPart{field: field, spelling: entry, reading: reading})
		}
	}
	return parts
}

// readEntry reads one entry; protocols are the labels a bare version number is
// tried with, in order: protocolName, protocolType, then tls.
func readEntry(entry, field string, protocols []string, keyed bool) tlsReading {
	t := mustTLS()
	cipherList := field == "protocolCipherSuites"
	if strings.HasPrefix(entry, "!") || strings.HasPrefix(entry, "-") {
		return switchedOffReading{}
	}
	if t.protocolTypes[normalize(entry)] {
		return protocolLabelReading{}
	}
	if name, ok := t.version(entry); ok {
		if cipherList {
			// An OpenSSL selector ("TLSv1.2"): the suites of a version, not the protocol.
			return algorithmReading{selects: true}
		}
		return versionReading{name}
	}
	// A bare version number is read with the first label that has it ("SSL" and "3.0").
	if field == "protocolVersion" {
		for _, protocol := range protocols {
			if name, ok := t.protocols[normalize(protocol+"v"+entry)]; ok {
				return versionReading{name}
			}
		}
	}
	if suite, ok := t.parseSuite(entry, true); ok {
		return suiteReading{components: suite, noKeyExchange: t.namesNoKeyExchange(entry)}
	}
	if cipherList {
		if parts, ok := t.readKeywords(entry, keyed); ok {
			return algorithmReading{parts: parts, selects: true}
		}
	}
	parts := partsOfName(entry, keyed, mustClassical())
	if !slices.ContainsFunc(parts, func(p classicalPart) bool { return p.family.Name != "" }) {
		// A TLS group the dataset has no family spelling for ("brainpoolP256r1tls13").
		f, ok := ResolveTLSGroup(entry)
		if !ok {
			return unknownReading{}
		}
		parts = []classicalPart{{family: f, run: entry, keyed: keyed}}
	}
	parts = slices.DeleteFunc(parts, func(p classicalPart) bool { return isParameterWord(p.unknown) })
	return algorithmReading{parts: parts, selects: cipherList}
}

// readKeywords reads a cipher-list entry made of OpenSSL keywords, joined by
// "+" ("EECDH+AESGCM"); ok is false when no part is a keyword or suite word.
func (t *tlsData) readKeywords(entry string, keyed bool) (parts []classicalPart, ok bool) {
	words := strings.Split(entry, "+")
	if !slices.ContainsFunc(words, func(word string) bool { _, found := t.keyword(word); return found }) {
		return nil, false
	}
	for _, word := range words {
		w, found := t.keyword(word)
		if !found {
			parts = append(parts, partsOfName(word, keyed, mustClassical())...)
			continue
		}
		for _, name := range w.Families {
			f, _, _ := Resolve(name)
			parts = append(parts, classicalPart{family: f, run: word, keyed: keyed})
		}
		for _, m := range w.Markers {
			parts = append(parts, classicalPart{component: m, run: word})
		}
	}
	return slices.DeleteFunc(parts, func(p classicalPart) bool { return isParameterWord(p.unknown) }), true
}

// keyword finds a cipher-string keyword, or a suite word spelled the same.
func (t *tlsData) keyword(word string) (suiteWord, bool) {
	if w, found := t.keywords[word]; found {
		return w, true
	}
	w, found := t.words[normalize(word)]
	return w, found && w.Spelling == word
}

// namesNoKeyExchange reports an IANA suite with no WITH, which splits the key
// exchange from the cipher: a TLS 1.3 suite ("TLS_AES_128_GCM_SHA256").
func (t *tlsData) namesNoKeyExchange(suite string) bool {
	return ianaSuite.MatchString(suite) && !slices.ContainsFunc(strings.Split(suite, "_"), func(w string) bool { return normalize(w) == "WITH" })
}

// keyExchange reports whether the part states the connection's key exchange and
// whether it names none (a TLS 1.3 suite, a protocol version, a cipher or hash alone).
func (p *tlsPart) keyExchange() (states, namesNone bool) {
	t := mustTLS()
	switch r := p.reading.(type) {
	case versionReading:
		return false, true
	case suiteReading:
		return !r.noKeyExchange, r.noKeyExchange
	case algorithmReading:
		states = slices.ContainsFunc(r.parts, func(c classicalPart) bool {
			return c.family.PQCStatus == Vulnerable || t.keyExchanges[c.family.Name]
		})
		symmetric := len(r.parts) > 0 && !slices.ContainsFunc(r.parts, func(c classicalPart) bool {
			return c.family.Name == "" || c.family.PQCStatus != NotApplicable
		})
		return states, symmetric
	}
	return false, false
}

// isParameterWord reports a word beside a named algorithm that is its size,
// version or RSA padding ("RC4-128", "RSA-PKCS1-v1.5-SHA-1"), not an unknown algorithm.
func isParameterWord(w string) bool {
	w = normalize(w)
	return isNumber(w) || (len(w) > 1 && w[0] == 'V' && isNumber(w[1:])) || w == "PKCS1" || w == "PSS" || w == "OAEP"
}

// pqc judges the part alone; judged is false for a switched-off entry and a
// protocol version, which only names no key exchange (see keyExchange).
func (p *tlsPart) pqc() (f Family, status Status, judged bool) {
	switch r := p.reading.(type) {
	case algorithmReading:
		found := make([]Family, 0, len(r.parts))
		unknown := r.selects
		for i := range r.parts {
			if r.parts[i].family.Name == "" {
				unknown = true
			} else {
				found = append(found, r.parts[i].family)
			}
		}
		f, status = worstFamily(found, unknown)
		return f, status, true
	case suiteReading:
		found := make([]Family, 0, len(r.components))
		for i := range r.components {
			if r.components[i].family.Name != "" {
				found = append(found, r.components[i].family)
			}
		}
		f, status = worstFamily(found, false)
		return f, status, true
	case unknownReading:
		return Family{}, Unassessed, true
	}
	return Family{}, "", false
}

// worstFamily judges one entry: classical beside post-quantum is a hybrid,
// otherwise the worst decides; an unknown word caps it at unassessed.
func worstFamily(found []Family, unknown bool) (Family, Status) {
	hasStatus := func(s Status) bool {
		return slices.ContainsFunc(found, func(f Family) bool { return f.PQCStatus == s })
	}
	if !unknown && hasStatus(Vulnerable) && hasStatus(Safe) {
		if h, _, ok := Resolve(hybridFamily); ok {
			return h, Hybrid
		}
	}
	worst := -1
	for i := range found {
		if worst < 0 || pqcRank[found[i].PQCStatus] < pqcRank[found[worst].PQCStatus] {
			worst = i
		}
	}
	if worst < 0 || (unknown && pqcRank[found[worst].PQCStatus] > pqcRank[Unassessed]) {
		return Family{}, Unassessed
	}
	return found[worst], found[worst].PQCStatus
}

// classifyTLS is Classify for a TLS finding.
func classifyTLS(metadata map[string]string) (Family, bool) {
	f, ok, _ := classifyTLSParts(metadata, readTLS(metadata))
	return f, ok
}

// classifyTLSParts gives the worst part, the first in tlsFields order on a
// tie, as from; a part that names no key exchange floors it at unassessed.
func classifyTLSParts(metadata map[string]string, parts []tlsPart) (worst Family, ok bool, from *tlsPart) {
	status := Status("")
	rank := 0
	stated, unstated := false, false
	for i := range parts {
		states, namesNone := parts[i].keyExchange()
		stated, unstated = stated || states, unstated || namesNone
		f, s, judged := parts[i].pqc()
		if !judged {
			continue
		}
		if r := pqcRank[s]; status == "" || r < rank {
			worst, status, rank, from = f, s, r, &parts[i]
		}
	}
	if status == "" || status == Unassessed || (unstated && !stated) {
		return Family{}, false, nil
	}
	if classical, _, found := Resolve(metadata["classicalAlgorithm"]); found && status == Safe && classical.PQCStatus == Vulnerable {
		h, combined := combine([]Family{worst, classical}, false)
		return h, combined, from
	}
	return worst, true, from
}

// suiteSource names the suite or cipher-list entry a part was read from, so
// it is not taken for the finding's own algorithm; empty otherwise.
func (p *tlsPart) suiteSource(algorithmName string) string {
	if p == nil || strings.TrimSpace(algorithmName) == p.spelling {
		return ""
	}
	switch r := p.reading.(type) {
	case suiteReading:
		return "the cipher suite " + p.spelling
	case algorithmReading:
		if r.selects {
			return "the cipher list entry " + p.spelling
		}
	}
	return ""
}

// classicalTLS gives the classical parts of a TLS finding's parts, and
// whether any part is known.
func classicalTLS(parts []tlsPart, algorithmName string) (out []classicalPart, known bool) {
	for i := range parts {
		source := parts[i].suiteSource(algorithmName)
		switch r := parts[i].reading.(type) {
		case algorithmReading:
			out = append(out, withSource(r.parts, source, isOtherAsset(parts[i].field))...)
			if r.selects {
				out = append(out, classicalPart{unknown: parts[i].spelling, selects: true})
			}
			known = true
		case suiteReading:
			out = append(out, withSource(partsOfSuite(r.components), source, isOtherAsset(parts[i].field))...)
			known = true
		case versionReading:
			out = append(out, classicalPart{component: r.name})
			known = true
		case unknownReading:
			out = append(out, classicalPart{unknown: parts[i].spelling})
		}
	}
	return out, known
}

func withSource(parts []classicalPart, source string, otherAsset bool) []classicalPart {
	out := slices.Clone(parts)
	for i := range out {
		out[i].source, out[i].otherAsset = source, otherAsset
	}
	return out
}

// isOtherAsset reports a field Classify reads that names another asset.
func isOtherAsset(field string) bool {
	return slices.Contains(familySources, field) && !slices.Contains(ownNames, field)
}

// tlsAsset is AssetFromMetadata for a TLS finding read into parts: Classify's
// family, with every other algorithm a part names as a part of the asset.
func tlsAsset(metadata map[string]string, parts []tlsPart) (Asset, bool) {
	f, ok, _ := classifyTLSParts(metadata, parts)
	if !ok {
		return Asset{}, false
	}
	a := assetFor(metadata, f)
	for i := range parts {
		for _, g := range familiesOf(parts[i].reading) {
			if g.Name != f.Name && g.PQCStatus != NotApplicable &&
				!slices.ContainsFunc(a.Parts, func(p Asset) bool { return p.Family.Name == g.Name }) {
				part := Asset{Family: g, Name: parts[i].spelling}
				part.setDates(readDates(nil, g, parts[i:i+1], nil))
				a.Parts = append(a.Parts, part)
			}
		}
	}
	a.setDates(readDates(metadata, f, parts, fieldCurves(metadata)))
	a.doubt = approvalDoubt(metadata, a)
	if a.doubt == "" && !oneAlgorithm(parts) {
		a.doubt = "a TLS finding that names a suite, a cipher selector, an unknown word or more than one algorithm"
	}
	return a, true
}

func familiesOf(r tlsReading) []Family {
	var out []Family
	switch r := r.(type) {
	case algorithmReading:
		for i := range r.parts {
			if r.parts[i].family.Name != "" {
				out = append(out, r.parts[i].family)
			}
		}
	case suiteReading:
		for i := range r.components {
			if r.components[i].family.Name != "" {
				out = append(out, r.components[i].family)
			}
		}
	}
	return out
}

// oneAlgorithm reports parts that, besides protocol versions and switched-off
// entries, are algorithm names of one family with no unknown word.
func oneAlgorithm(parts []tlsPart) bool {
	var families []string
	for i := range parts {
		switch r := parts[i].reading.(type) {
		case algorithmReading:
			if r.selects || slices.ContainsFunc(r.parts, func(p classicalPart) bool { return p.family.Name == "" }) {
				return false
			}
			for j := range r.parts {
				if !slices.Contains(families, r.parts[j].family.Name) {
					families = append(families, r.parts[j].family.Name)
				}
			}
		case suiteReading, unknownReading:
			return false
		}
	}
	return len(families) == 1
}
