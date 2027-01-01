// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// The pqc verdict logic (docs/proposals/assess.md §4). It reads the
// CycloneDX fields and the vendor-neutral cbom-netscan:kex: properties
// (MAPPING.md §4.5). Where they do not settle a verdict, or contradict each
// other, the verdict is unknown, never a guess; and where an error is
// unavoidable, it leans to "classical", since a false "post-quantum" is the
// worst outcome (docs/PLAN.md §7 S13).

// ProtocolResult is the pqc verdict for one protocol component.
type ProtocolResult struct {
	BOMRef string `json:"bomRef"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	// Service is the TLS service, such as ssl-vpn-tls or admin-https-tls,
	// when the protocol's settings tell it.
	Service        string     `json:"service,omitempty"`
	Version        string     `json:"version,omitempty"`
	KeyExchange    KexResult  `json:"keyExchange"`
	Authentication AuthResult `json:"authentication"`
	// FromPhase1 and FromPhase1Ref name the phase 1 whose verdicts an IPsec
	// phase 2 takes (§4.4), when it does. One that can send its traffic without
	// encryption takes only that of authentication. Where any one of several can
	// create its keys, OrPhase1 are the others, and the verdicts are those of all.
	FromPhase1    string         `json:"fromPhase1,omitempty"`
	FromPhase1Ref string         `json:"fromPhase1Ref,omitempty"`
	OrPhase1      []ComponentRef `json:"orPhase1,omitempty"`
	Place

	comp *Component // the protocol's component in the CBOM
}

// Phase1s are the names of the phase 1s that an IPsec phase 2 takes its verdicts
// from; any one of them can create its keys.
func (p *ProtocolResult) Phase1s() []string {
	names := []string{p.FromPhase1}
	for _, other := range p.OrPhase1 {
		names = append(names, other.Name)
	}
	return slices.DeleteFunc(names, func(name string) bool { return name == "" })
}

// KexResult is the key exchange verdict of a protocol.
type KexResult struct {
	Verdict      string `json:"verdict"`
	Label        string `json:"label"`
	NISTCategory int    `json:"nistCategory,omitempty"`
	// Offered are the options as recorded (kex:options), Rounds the RFC 9370
	// additional rounds; Options are the combinations a peer can negotiate.
	Offered []string   `json:"offered,omitempty"`
	Rounds  [][]string `json:"additionalRounds,omitempty"`
	// PPK is the RFC 8784 post-quantum preshared key of an IKEv2 tunnel:
	// "required", "optional", "not-applied" (configured, but the firmware
	// leaves it out), or "unknown".
	PPK     string      `json:"ppk,omitempty"`
	Options []KexOption `json:"options"`
	Notes   []string    `json:"notes"`
	Reason  string      `json:"reason,omitempty"`
	// Facts are the IDs of the firmware facts (such as fortios-facts.json)
	// the verdict rests on, for what a backup does not show.
	Facts []string `json:"facts,omitempty"`
	// OfferedSource is "firmware-fact" when Offered comes from a fact (the
	// options the firmware offers at least) rather than the configuration.
	OfferedSource string `json:"offeredSource,omitempty"`
	noOwn         bool   // a phase 2 without PFS: no key exchange of its own
	// final marks an unknown verdict that no firmware fact may settle: the
	// CBOM contradicts itself, or its options were too many to read.
	final bool
	// unsure is why it is not known what the options are, on a tunnel that
	// has its verdict all the same, from a required preshared key.
	unsure string
}

// KexOption is one combination a peer can negotiate.
type KexOption struct {
	Algorithms   []string `json:"algorithms"`
	Class        string   `json:"class"` // one of the Class constants
	NISTCategory int      `json:"nistCategory,omitempty"`
}

// The classes of a KexOption, by the KEMs and groups it combines.
const (
	ClassPQ           = "pq"           // a NIST-standard post-quantum KEM, no classical key exchange
	ClassHybrid       = "hybrid"       // a NIST-standard post-quantum KEM and a classical key exchange
	ClassOtherKEM     = "other-kem"    // a post-quantum KEM, but none that is a NIST standard
	ClassClassical    = "classical"    // classical key exchange only
	ClassUnrecognised = "unrecognised" // something not recognised
)

// AuthResult is the authentication verdict of a protocol.
type AuthResult struct {
	Verdict      string   `json:"verdict"`
	Label        string   `json:"label"`
	NISTCategory int      `json:"nistCategory,omitempty"`
	Algorithms   []string `json:"algorithms"`
	Certificates []string `json:"certificates,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	// Method is one side's method (Remote only): psk, signature, eap or
	// unknown.
	Method string `json:"method,omitempty"`
	// Local and Remote are an IKE tunnel's two directions (RFC 7296 §2.15):
	// how this device authenticates, and how its peer does. Impersonating
	// either side is enough, so the verdict is the weaker of the two.
	Local  *AuthResult `json:"local,omitempty"`
	Remote *AuthResult `json:"remote,omitempty"`
	// Notes are the IDs of the rule set's notes that apply, such as
	// cert-not-in-backup; for an IKE tunnel, those of both directions.
	Notes []string `json:"notes,omitempty"`
}

// ppkNotApplied is the KexResult.PPK of a key that is configured but that the
// firmware does not apply, so it protects nothing.
const ppkNotApplied = "not-applied"

const (
	// maxOptions bounds the combinations of an IKEv2 tunnel's groups and
	// additional rounds; maxNames the length of one recorded list. A crafted
	// CBOM cannot make either explode.
	maxOptions = 4096
	maxNames   = 256
	// maxChain bounds a certificate chain walk.
	maxChain = 8
)

// ikeVersion normalises an IKE version ("1", "1.0", "IKEv1", "v2"...) to
// "1" or "2"; anything else is "" (unknown).
func ikeVersion(v string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "ike"), "v")
	switch s {
	case "1", "1.0":
		return "1"
	case "2", "2.0":
		return "2"
	}
	return ""
}

// legacyTLS reports whether a TLS version ("1.2", "TLSv1.2", "DTLS 1.2",
// "SSLv3"...) is TLS 1.2 or older, which has no KEM key exchange.
func legacyTLS(v string) bool {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(v)), " ", "")
	if strings.HasPrefix(s, "ssl") {
		return true
	}
	for _, p := range []string{"dtlsv", "tlsv", "dtls", "tls"} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimPrefix(s, p)
			break
		}
	}
	return slices.Contains([]string{"1.0", "1.1", "1.2", "1"}, strings.TrimPrefix(s, "v"))
}

// tls13 reports whether a TLS version is 1.3 ("1.3", "TLSv1.3", "DTLS 1.3").
func tls13(v string) bool {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(v)), " ", "")
	for _, p := range []string{"dtlsv", "tlsv", "dtls", "tls"} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimPrefix(s, p)
			break
		}
	}
	return strings.TrimPrefix(s, "v") == "1.3"
}

// piece is what one option, or part of one, contributes.
type piece struct {
	std       bool // a NIST-standardised post-quantum KEM
	classical bool // a classical key exchange
	other     bool // a post-quantum KEM that is not a NIST standard
	unrec     bool // something not recognised
	// cat is the strongest category of its standard KEMs, 0 if none: an
	// attacker has to break every KEM in one option.
	cat   int
	names []string
	why   string // for unrec: why
}

func (p piece) add(q piece) piece {
	p.std, p.classical, p.other, p.unrec = p.std || q.std, p.classical || q.classical, p.other || q.other, p.unrec || q.unrec
	p.cat = max(p.cat, q.cat)
	p.names = append(slices.Clone(p.names), q.names...)
	if p.why == "" {
		p.why = q.why
	}
	return p
}

func (p piece) class() string {
	switch {
	case p.unrec:
		return ClassUnrecognised
	case p.std && p.classical:
		return ClassHybrid
	case p.std:
		return ClassPQ
	case p.other:
		return ClassOtherKEM
	}
	return ClassClassical
}

type pqcRun struct {
	c *CBOM
	d *rules.PQCData
	// own is set for a CBOM written by cbom-netscan, which records the kex:
	// properties wherever it knows the options: their absence then means
	// the options are unknown, not that the references tell all.
	own       bool
	kex       map[*Component]KexResult
	auth      map[*Component]AuthResult
	names     map[*Component]map[string][]*Component
	bySubject map[string][]*Component
	// on, facts, firmware and fipsCC decide what the firmware can offer at
	// all: the platform of the CBOM's device, its fact table, its firmware
	// version, and its FIPS-CC mode ("on", "off", or "" when not known).
	// fipsRaw is the recorded value, "" when none.
	on       origin
	facts    *rules.FactSet
	firmware string
	fipsCC   string
	fipsRaw  string
}

// ownCBOM reports whether c was written by cbom-netscan: its metadata names
// the tool, or (if another tool rewrote the metadata) a component carries a
// cbom-netscan property.
func ownCBOM(c *CBOM) bool {
	if c.Generator == "cbom-netscan" || strings.HasPrefix(c.Generator, "cbom-netscan ") {
		return true
	}
	for _, comp := range c.Components {
		for k := range comp.Properties {
			if strings.HasPrefix(k, "cbom-netscan:") {
				return true
			}
		}
	}
	return false
}

// runPQC gives every protocol component its verdicts, ordered by name and
// bom-ref.
func runPQC(c *CBOM, rs *rules.RuleSet, on origin, facts *rules.FactSet) []ProtocolResult {
	r := &pqcRun{
		c: c, d: rs.PQC, own: ownCBOM(c),
		kex:   map[*Component]KexResult{},
		auth:  map[*Component]AuthResult{},
		names: map[*Component]map[string][]*Component{},
		on:    on, facts: facts, firmware: on.property(c.Properties, "firmware"),
		fipsRaw: on.property(c.Properties, "fips-cc:value"),
	}
	switch r.fipsRaw {
	case "enable":
		r.fipsCC = "on"
	case "disable":
		r.fipsCC = "off"
	}
	out := []ProtocolResult{}
	for _, comp := range c.Components {
		if comp.AssetType != "protocol" {
			continue
		}
		res := ProtocolResult{BOMRef: comp.Ref, Name: comp.Name, Type: comp.ProtoType, Version: comp.ProtoVer, comp: comp}
		if comp.ProtoType == "ipsec" {
			var parents []*Component
			res.KeyExchange, res.Authentication, parents = r.phase2(comp)
			for i, parent := range parents {
				if i == 0 {
					res.FromPhase1, res.FromPhase1Ref = parent.Name, parent.Ref
				} else {
					res.OrPhase1 = append(res.OrPhase1, ComponentRef{BOMRef: parent.Ref, Name: parent.Name, Type: parent.AssetType})
				}
			}
		} else {
			res.KeyExchange, res.Authentication = r.kexFor(comp), r.authFor(comp)
		}
		if comp.ProtoType == "tls" {
			res.Service = serviceOf(comp)
		}
		res.KeyExchange.Label = rules.Label(r.d.KeyExchange, res.KeyExchange.Verdict)
		res.Authentication.Label = rules.Label(r.d.Authentication, res.Authentication.Verdict)
		for _, side := range []*AuthResult{res.Authentication.Local, res.Authentication.Remote} {
			if side != nil {
				side.Label = rules.Label(r.d.Authentication, side.Verdict)
			}
		}
		res.Place = placeOf(comp.Occurrences, defaultsTable(comp))
		out = append(out, res)
	}
	slices.SortStableFunc(out, func(a, b ProtocolResult) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.BOMRef, b.BOMRef)
	})
	return out
}

// touchesDuplicate reports whether p, or anything it references, uses a
// bom-ref that more than one component has: which one is meant is unknown.
func (r *pqcRun) touchesDuplicate(p *Component) bool {
	lists := [][]string{{p.Ref}, p.Refs, p.IKEKE, p.IKEAuth, p.DependsOn}
	if p.ProtoType == "ipsec" {
		lists = append(lists, p.IKEEncr) // whether it encrypts counts too
	}
	for _, list := range lists {
		if slices.ContainsFunc(list, r.c.Duplicated) {
			return true
		}
	}
	return false
}

// classify says what an algorithm component contributes to a key exchange.
// Its identity (OID, or name without one) decides before its primitive: a
// standard KEM recorded as something else is a contradiction, not a
// classical exchange. A combiner's parts are followed one level only, so a
// reference cycle cannot loop.
func (r *pqcRun) classify(comp *Component, depth int) piece {
	name := clip(comp.Name, 80)
	if a, ok := r.d.KEM(comp.OID, comp.Name); ok && comp.Primitive != "kem" {
		return piece{unrec: true, names: []string{name}, why: fmt.Sprintf("%s is %s but is not recorded as a KEM", name, a.Name)}
	}
	switch comp.Primitive {
	case "kem":
		if a, ok := r.d.KEM(comp.OID, comp.Name); ok {
			return piece{std: true, cat: a.Category, names: []string{name}}
		}
		return piece{other: true, names: []string{name}}
	case "key-agree":
		return piece{classical: true, names: []string{name}}
	case "combiner":
		unrec := piece{unrec: true, names: []string{name}, why: fmt.Sprintf("the parts of %s are not recorded or not recognised", name)}
		if depth > 0 || len(comp.DependsOn) == 0 {
			return unrec
		}
		p := piece{}
		for _, ref := range comp.DependsOn {
			part := r.c.Get(ref)
			if part == nil || part.AssetType != "algorithm" {
				return unrec
			}
			q := r.classify(part, depth+1)
			if q.unrec {
				return unrec
			}
			p = p.add(q)
		}
		p.names = []string{name}
		return p
	}
	return piece{unrec: true, names: []string{name}, why: fmt.Sprintf("%s is not a recognised key exchange", name)}
}

// directAlgorithms are the algorithm components a protocol references
// itself (cryptoRefArray, cipher suites, IKEv2 ke). The parts of a combiner
// are not among them unless the protocol references them too.
func (r *pqcRun) directAlgorithms(p *Component) []*Component {
	var out []*Component
	seen := map[*Component]bool{}
	for _, ref := range append(slices.Clone(p.Refs), p.IKEKE...) {
		if c := r.c.Get(ref); c != nil && c.AssetType == "algorithm" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// resolve turns an option name from a kex: property into what it
// contributes, looking only among the protocol's direct references.
func (r *pqcRun) resolve(p *Component, name string) piece {
	if name == model.KexUnknown {
		return piece{unrec: true, names: []string{name}, why: whyUnknown(p, "an option is not recognised by the tool that made the CBOM")}
	}
	idx, ok := r.names[p]
	if !ok {
		idx = map[string][]*Component{}
		for _, c := range r.directAlgorithms(p) {
			idx[c.Name] = append(idx[c.Name], c)
		}
		r.names[p] = idx
	}
	if found := idx[name]; len(found) == 1 {
		return r.classify(found[0], 0)
	}
	return piece{unrec: true, names: []string{clip(name, 80)}, why: fmt.Sprintf("option %s matches %d of the protocol's references, not one", clip(name, 80), len(idx[name]))}
}

// whyUnknown is why a protocol's key exchange options are not known: what the
// CBOM says (model.PropKexUnknownReason), or else otherwise.
func whyUnknown(p *Component, otherwise string) string {
	return cmp.Or(clip(strings.TrimSpace(p.Properties[model.PropKexUnknownReason]), 200), otherwise)
}

// kexFor computes, once per protocol, its own key exchange verdict.
func (r *pqcRun) kexFor(p *Component) KexResult {
	if k, ok := r.kex[p]; ok {
		return k
	}
	k := r.computeKex(p)
	if p.ProtoType == "tls" {
		k = r.withFacts(p, k)
	}
	r.kex[p] = k
	return k
}

// fipsModeUnknown handles a firmware whose facts depend on the FIPS-CC mode
// when the mode is not known: not recorded, or recorded as a value the facts
// do not cover (such as fips-ciphers). A post-quantum verdict from the
// configuration becomes unknown when, in FIPS-CC mode, a fact says the
// firmware offers no post-quantum group for the service: the mode could make
// the recorded groups unavailable, and unknown beats a guess either way. An
// unknown verdict without recorded options says why no fact applies.
func (r *pqcRun) fipsModeUnknown(service string, k KexResult) KexResult {
	mode := func(noun string) string {
		if r.fipsRaw == "" {
			return "the CBOM does not record " + noun
		}
		return "the CBOM records " + noun + " as " + strconv.Quote(clip(r.fipsRaw, 20)) + ", which the facts do not cover"
	}
	var ids []string
	for i := range r.facts.Facts {
		f := &r.facts.Facts[i]
		if f.FIPSCC == "on" && f.KeyExchange == "classical" && f.Holds(service, r.firmware, "on") {
			ids = append(ids, f.ID)
		}
	}
	if recordsPQ(k) && len(ids) > 0 {
		k.Verdict, k.NISTCategory, k.Notes = rules.VerdictUnknown, 0, []string{}
		k.Reason = "the CBOM records post-quantum options, but by firmware fact " + strings.Join(ids, ", ") + " " + r.on.os + " " + clip(r.firmware, 20) + " offers none for this service in FIPS-CC mode, and " + mode("that mode")
		k.Facts = ids
		return k
	}
	if k.Verdict == rules.VerdictUnknown && len(k.Offered) == 0 {
		k.Reason += "; the firmware facts for " + r.on.os + " " + clip(r.firmware, 20) + " depend on the FIPS-CC mode, and " + mode("it")
	}
	return k
}

// withFacts applies the firmware facts to a TLS protocol's key exchange:
// what its firmware can offer at all, which a backup does not show. A fact
// holds only for its service, the exact firmware version, and its FIPS-CC
// mode (rules.Fact.Holds).
//
//   - A classical fact (no post-quantum group exists) makes the verdict
//     classical. If the CBOM records post-quantum options anyway, that is a
//     contradiction and the verdict is unknown; except in FIPS-CC mode, which
//     Fortinet documents as making the groups unavailable whatever the
//     configuration lists.
//   - A pq-optional fact (post-quantum offered automatically, classical
//     still accepted) applies to TLS 1.3 whose options the CBOM does not
//     record, as admin HTTPS has no setting for them.
//   - Without a fact, an unknown verdict says why none applies.
//   - A CBOM that contradicts itself stays unknown, whatever a fact says.
func (r *pqcRun) withFacts(p *Component, k KexResult) KexResult {
	if r.facts == nil || legacyTLS(p.ProtoVer) || r.firmware == "" || k.final {
		return k
	}
	service := serviceOf(p)
	if service == "" || !r.on.has(p) {
		return k
	}
	var held []*rules.Fact
	covered := false // some fact covers this version in either FIPS-CC mode
	for i := range r.facts.Facts {
		f := &r.facts.Facts[i]
		if f.Holds(service, r.firmware, r.fipsCC) {
			held = append(held, f)
		}
		if f.Holds(service, r.firmware, "on") || f.Holds(service, r.firmware, "off") {
			covered = true
		}
	}
	if len(held) == 0 {
		if covered && r.fipsCC == "" {
			return r.fipsModeUnknown(service, k)
		}
		if k.Verdict == rules.VerdictUnknown && len(k.Offered) == 0 {
			k.Reason += "; no firmware fact covers " + r.on.os + " " + clip(r.firmware, 20) + " for this service"
		}
		return k
	}
	// Facts that hold together agree: the fact table refuses contradictions.
	f := held[0]
	var ids []string
	for _, h := range held {
		ids = append(ids, h.ID)
	}
	switch f.KeyExchange {
	case "classical":
		if recordsPQ(k) && f.FIPSCC != "on" {
			k.Verdict, k.NISTCategory, k.Notes = rules.VerdictUnknown, 0, []string{}
			k.Reason = "the CBOM records post-quantum options, but by firmware fact " + f.ID + " " + r.on.os + " " + clip(r.firmware, 20) + " offers none for this service"
			k.Facts = ids
			return k
		}
		k.Verdict, k.NISTCategory, k.Reason, k.Notes = rules.VerdictClassical, 0, "", []string{}
		k.Facts = ids
	case "pq-optional":
		if p.ProtoVer != "1.3" || k.Verdict != rules.VerdictUnknown || len(k.Offered) > 0 {
			return k
		}
		cat := 0
		for _, name := range f.OffersAtLeast {
			if c := r.groupCategory(name); c > 0 && (cat == 0 || c < cat) {
				cat = c
			}
		}
		k.Verdict, k.NISTCategory, k.Reason, k.Notes = rules.VerdictPQOptional, cat, "", []string{}
		k.Offered, k.OfferedSource, k.Facts = slices.Clone(f.OffersAtLeast), "firmware-fact", ids
	}
	return k
}

// recordsPQ reports whether the CBOM records a post-quantum option for a TLS
// protocol, whatever the verdict: one option that is not recognised makes the
// verdict unknown, and the others are still there. An option that names
// ML-KEM counts even when the CBOM does not describe it.
func recordsPQ(k KexResult) bool {
	return slices.ContainsFunc(k.Options, func(o KexOption) bool {
		return o.Class == ClassPQ || o.Class == ClassHybrid || o.Class == ClassOtherKEM
	}) || slices.ContainsFunc(k.Offered, mlkemInName.MatchString)
}

// mlkemInName finds the ML-KEM parameter set at the end of a TLS group name
// such as X25519MLKEM768 or SecP384r1MLKEM1024 (RFC 10024).
var mlkemInName = regexp.MustCompile(`MLKEM(512|768|1024)$`)

// groupCategory is the NIST category of a TLS group with ML-KEM, from the
// rule set's KEM table, or 0.
func (r *pqcRun) groupCategory(name string) int {
	m := mlkemInName.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	if a, ok := r.d.KEM("", "ML-KEM-"+m[1]); ok {
		return a.Category
	}
	return 0
}

func (r *pqcRun) computeKex(p *Component) KexResult {
	c := &kexCalc{r: r, p: p, k: KexResult{Options: []KexOption{}, Notes: []string{}},
		ike: p.ProtoType == "ike", ipsec: p.ProtoType == "ipsec", ver: ikeVersion(p.ProtoVer)}
	if r.touchesDuplicate(p) {
		return c.contradiction("the protocol references a bom-ref that more than one component uses")
	}
	if p.ProtoType == "tls" && legacyTLS(p.ProtoVer) {
		// Whatever TLS 1.2 or below negotiates is classical: it has no KEM
		// key exchange, even if a group list shared with TLS 1.3 names one.
		c.k.Verdict = rules.VerdictClassical
		if v, ok := p.Properties[model.PropKexOptions]; ok {
			c.k.Offered = strings.Fields(v)
		}
		return c.k
	}
	roundProps, res, done := c.ikeExtensions()
	if done {
		return res
	}
	initial, rounds, res, done := c.pieces(roundProps)
	if done {
		return res
	}
	options, res, done := c.combine(initial, rounds)
	if done {
		return res
	}
	return c.judge(options)
}

// kexCalc is one computeKex call: the protocol and the result so far. An
// early verdict returns the result as it stands, so what was read before it
// (offered options, rounds, PPK) stays in the report.
type kexCalc struct {
	r          *pqcRun
	p          *Component
	k          KexResult
	ike, ipsec bool
	ver        string // the IKE version, "1", "2" or "" (unknown)
	ppkWhy     string // why it is unknown whether a PPK applies, if it is
}

// undecided ends with unknown: the CBOM does not say enough. A firmware fact
// may still settle it.
func (c *kexCalc) undecided(reason string) KexResult {
	c.k.Verdict, c.k.Reason, c.k.NISTCategory, c.k.Notes = rules.VerdictUnknown, reason, 0, []string{}
	return c.k
}

// contradiction ends with unknown for good: the CBOM says something
// impossible, so what it says is not to be trusted, and no firmware fact
// applies to it either.
func (c *kexCalc) contradiction(reason string) KexResult {
	c.k.final = true
	return c.undecided(reason)
}

// tooMany ends as unknown does, but no firmware fact applies: options that
// were not read may contradict it.
func (c *kexCalc) tooMany(reason string) KexResult {
	c.k.final = true
	return c.unknown(reason)
}

// unknown ends with unknown too, unless a required RFC 8784 PPK protects
// whatever is negotiated.
func (c *kexCalc) unknown(reason string) KexResult {
	if c.k.PPK == "required" {
		c.k.Verdict, c.k.Reason, c.k.unsure = rules.VerdictPPK, "", reason
		c.k.Notes = append(c.k.Notes, rules.NotePPK)
		return c.k
	}
	return c.undecided(reason)
}

// ikeExtensions reads the RFC 8784 PPK and the RFC 9370 additional rounds.
// PPKs belong to an IKEv2 SA, rounds to IKEv2 and its child SAs; anywhere
// else the properties contradict the protocol, and the result is returned
// with done set.
func (c *kexCalc) ikeExtensions() (roundProps []string, res KexResult, done bool) {
	ppk, hasPPK := c.p.Properties[model.PropKexPPK]
	for n := 1; n <= 7; n++ {
		if v, ok := c.p.Properties[model.PropKexAdditional(n)]; ok {
			roundProps = append(roundProps, v)
		}
	}
	switch {
	case hasPPK && !c.ike && !c.ipsec:
		return nil, c.contradiction("an RFC 8784 post-quantum preshared key is recorded on a protocol that is not IKE"), true
	case hasPPK && c.ike && c.ver == "1":
		return nil, c.contradiction("an RFC 8784 post-quantum preshared key is recorded on an IKEv1 tunnel; RFC 8784 is IKEv2-only"), true
	case hasPPK && c.ike && !slices.Contains([]string{"required", "optional", model.KexUnknown}, ppk):
		return nil, c.contradiction("the recorded RFC 8784 post-quantum preshared key setting is not recognised"), true
	case hasPPK && c.ike && c.ver == "":
		c.k.PPK = model.KexUnknown // RFC 8784 applies only if this is IKEv2
	case hasPPK && c.ike:
		c.k.PPK = ppk // a phase 2's own PPK property is ignored: the PPK belongs to its IKE SA
	}
	c.ppkWithEAP()
	if len(roundProps) > 0 && !c.ike && !c.ipsec {
		return nil, c.contradiction("RFC 9370 additional key exchanges are recorded on a protocol that is not IKE or IPsec"), true
	}
	if len(roundProps) > 0 && c.ike && c.ver == "1" {
		return nil, c.contradiction("RFC 9370 additional key exchanges are recorded on an IKEv1 tunnel; RFC 9370 is IKEv2-only"), true
	}
	return roundProps, KexResult{}, false
}

// ppkWithEAP corrects the recorded PPK of a FortiOS tunnel that uses EAP.
// Before FortiOS 8.0.0 the firmware silently leaves the PPK out of such a
// tunnel, even with ppk require (the sources of note ppk-eap), so it counts
// for nothing. When the CBOM does not record the firmware, whether the PPK
// applies is unknown.
func (c *kexCalc) ppkWithEAP() {
	if c.k.PPK == "" || fortiOS.property(c.p.Properties, "eap") != "enable" {
		return
	}
	switch before, known := rules.FirmwareBefore(fortiOS.property(c.r.c.Properties, "firmware"), "8.0.0"); {
	case !known:
		c.k.PPK = model.KexUnknown
		c.ppkWhy = "before 8.0.0 FortiOS does not apply a post-quantum preshared key with EAP, and the CBOM does not record the firmware"
	case before:
		c.k.PPK = ppkNotApplied
	}
}

// pieces reads what each option contributes, and each option of each
// additional round: from kex:options where the CBOM records them, otherwise
// from the protocol's references.
func (c *kexCalc) pieces(roundProps []string) (initial []piece, rounds [][]piece, res KexResult, done bool) {
	v, ok := c.p.Properties[model.PropKexOptions]
	if !ok {
		initial, res, done = c.referencedPieces()
		return initial, nil, res, done
	}
	c.k.Offered = strings.Fields(v)
	if len(c.k.Offered) > maxNames {
		return nil, nil, c.tooMany(fmt.Sprintf("more than %d key exchange options are recorded", maxNames)), true
	}
	if len(c.k.Offered) == 1 && c.k.Offered[0] == model.KexNone {
		c.k.noOwn = true
		c.k.Verdict, c.k.Reason = rules.VerdictUnknown, "the protocol records no key exchange of its own"
		return nil, nil, c.k, true
	}
	for _, name := range c.k.Offered {
		initial = append(initial, c.r.resolve(c.p, name))
	}
	for n, v := range roundProps {
		round, res, done := c.roundPieces(n, v)
		if done {
			return nil, nil, res, true
		}
		rounds = append(rounds, round)
	}
	return initial, rounds, KexResult{}, false
}

// roundPieces reads additional round n+1 (RFC 9370). Its option "none"
// adds nothing, which makes the round optional.
func (c *kexCalc) roundPieces(n int, v string) ([]piece, KexResult, bool) {
	names := strings.Fields(v)
	if len(names) > maxNames {
		return nil, c.tooMany(fmt.Sprintf("more than %d options are recorded for an additional round", maxNames)), true
	}
	c.k.Rounds = append(c.k.Rounds, names)
	var round []piece
	for _, name := range names {
		if name == model.KexNone {
			round = append(round, piece{names: []string{}})
			continue
		}
		round = append(round, c.r.resolve(c.p, name))
	}
	if len(round) == 0 {
		round = []piece{{unrec: true, why: fmt.Sprintf("additional round %d lists no option", n+1)}}
	}
	return round, KexResult{}, false
}

// referencedPieces reads the options of a protocol without kex:options from
// its references. Only another tool's CBOM whose key exchange references
// are all classical gets options this way, one per reference; anything else
// is unknown.
func (c *kexCalc) referencedPieces() ([]piece, KexResult, bool) {
	comps := c.r.directAlgorithms(c.p)
	hasPQ := slices.ContainsFunc(comps, func(x *Component) bool { return x.Primitive == "kem" || x.Primitive == "combiner" })
	unclear := slices.ContainsFunc(comps, func(x *Component) bool {
		return x.Primitive == "" || x.Primitive == "other" || x.Primitive == "unknown"
	})
	switch {
	case c.r.own:
		// cbom-netscan records kex:options wherever it knows them. (A CBOM
		// with any cbom-netscan property counts as its own, so additional
		// rounds without options always end here.)
		return nil, c.unknown(whyUnknown(c.p, "the CBOM does not record the key exchange options")), true
	case hasPQ:
		return nil, c.unknown("the CBOM lists post-quantum or hybrid key exchange but not which options a peer can choose (no cbom-netscan:kex:options)"), true
	case unclear:
		return nil, c.unknown("the CBOM references an algorithm whose role cannot be told, which may be a key exchange"), true
	}
	var initial []piece
	for _, comp := range comps {
		if comp.Primitive == "key-agree" {
			c.k.Offered = append(c.k.Offered, comp.Name)
			initial = append(initial, c.r.classify(comp, 0))
		}
	}
	if len(initial) == 0 {
		return nil, c.unknown("the CBOM does not record the key exchange"), true
	}
	return initial, KexResult{}, false
}

// combine gives every combination a peer can negotiate: each initial option
// with one option of each additional round.
func (c *kexCalc) combine(initial []piece, rounds [][]piece) ([]piece, KexResult, bool) {
	options := make([]piece, len(initial))
	copy(options, initial)
	for _, round := range rounds {
		if len(options)*len(round) > maxOptions {
			return nil, c.tooMany(fmt.Sprintf("more than %d combinations of key exchange options", maxOptions)), true
		}
		next := make([]piece, 0, len(options)*len(round))
		for _, o := range options {
			for _, choice := range round {
				next = append(next, o.add(choice))
			}
		}
		options = next
	}
	return options, KexResult{}, false
}

// kexSummary is what the combinations add up to.
type kexSummary struct {
	allStd   bool   // every option has a NIST KEM
	allPQ    bool   // every option has a post-quantum KEM, NIST or not
	anyStd   bool   // some option has a NIST KEM
	anyAlone bool   // some option has a NIST KEM and no classical exchange
	anyUnrec bool   // some option is not recognised
	anyOther bool   // some option has a post-quantum KEM that is not a NIST standard
	cat      int    // the lowest category of the options with a NIST KEM
	why      string // why the first unrecognised option is not recognised
}

// summarise lists the combinations in the result and adds them up.
func (c *kexCalc) summarise(options []piece) kexSummary {
	s := kexSummary{allStd: len(options) > 0, allPQ: len(options) > 0}
	for _, o := range options {
		c.k.Options = append(c.k.Options, KexOption{Algorithms: o.names, Class: o.class(), NISTCategory: o.cat})
		s.anyOther = s.anyOther || o.other
		s.allPQ = s.allPQ && (o.std || o.other)
		switch {
		case o.unrec:
			s.anyUnrec = true
			if s.why == "" {
				s.why = o.why
			}
		case o.std:
			s.anyStd = true
			s.anyAlone = s.anyAlone || !o.classical
			if s.cat == 0 || o.cat < s.cat {
				s.cat = o.cat
			}
		default:
			s.allStd = false
		}
	}
	return s
}

// judge gives the verdict, the NIST category and the notes from the
// combinations.
func (c *kexCalc) judge(options []piece) KexResult {
	s := c.summarise(options)
	mandatoryRound := false
	for _, round := range c.k.Rounds {
		mandatoryRound = mandatoryRound || !slices.Contains(round, model.KexNone)
	}
	if res, done := c.verdict(s, len(options)); done {
		return res
	}
	// A TLS protocol whose version is not recorded may be TLS 1.2 or below,
	// where no KEM applies, so nothing better than classical can be claimed.
	if c.p.ProtoType == "tls" && !tls13(c.p.ProtoVer) && c.k.Verdict != rules.VerdictClassical {
		return c.undecided("the TLS version is not recorded; TLS 1.2 and below have no KEM key exchange, so the post-quantum options may not apply")
	}
	c.k.NISTCategory = s.cat
	if c.k.Verdict == rules.VerdictOtherPQ {
		// Some option has no NIST category, and the peer may pick it.
		c.k.NISTCategory = 0
	}
	c.addNotes(s, mandatoryRound)
	return c.k
}

// verdict sets the key exchange verdict from the summary of n combinations,
// or returns an unknown result with done set.
func (c *kexCalc) verdict(s kexSummary, n int) (res KexResult, done bool) {
	switch {
	case s.anyUnrec || n == 0:
		why := s.why
		if why == "" {
			why = "the CBOM does not record the key exchange"
		}
		return c.unknown(why), true
	case c.ike && c.ver == "1" && (s.anyStd || s.anyOther):
		return c.contradiction("a KEM is recorded on an IKEv1 tunnel; post-quantum key exchange in IKE needs IKEv2 (RFC 9370)"), true
	case s.allStd && s.anyAlone:
		c.k.Verdict = rules.VerdictPQ
	case s.allStd:
		c.k.Verdict = rules.VerdictHybrid
	case s.allPQ:
		// Every option has a post-quantum KEM, but some only one that is not a
		// NIST standard: protected only as far as that KEM holds.
		c.k.Verdict = rules.VerdictOtherPQ
	case c.k.PPK == "required":
		c.k.Verdict = rules.VerdictPPK
	case c.k.PPK == model.KexUnknown && c.ppkWhy != "":
		return c.undecided(c.ppkWhy), true
	case c.k.PPK == model.KexUnknown && c.ver == "":
		return c.undecided("whether an RFC 8784 post-quantum preshared key applies is not known (the IKE version is unknown)"), true
	case c.k.PPK == model.KexUnknown:
		return c.undecided("the CBOM does not say whether the RFC 8784 post-quantum preshared key is required or optional"), true
	case s.anyStd || c.k.PPK == "optional":
		c.k.Verdict = rules.VerdictPQOptional
	default:
		c.k.Verdict = rules.VerdictClassical
	}
	return KexResult{}, false
}

// addNotes adds the notes a verdict carries.
func (c *kexCalc) addNotes(s kexSummary, mandatoryRound bool) {
	k := &c.k
	if s.anyAlone {
		k.Notes = append(k.Notes, rules.NoteMLKEMAlone)
	}
	if s.cat == 1 {
		k.Notes = append(k.Notes, rules.NoteLowestCategory)
	}
	if s.anyOther {
		k.Notes = append(k.Notes, rules.NoteOtherKEM)
	}
	if k.PPK == "required" || k.PPK == "optional" {
		k.Notes = append(k.Notes, rules.NotePPK)
	}
	if k.PPK == ppkNotApplied {
		k.Notes = append(k.Notes, rules.NotePPKEAP)
	}
	// In IKEv1 a strong pre-shared key would keep the keys from a quantum
	// computer (RFC 8784 §1); the CBOM cannot show its strength, and such
	// keys are often passwords, so it is noted, not counted.
	if c.ike && c.ver == "1" && k.Verdict == rules.VerdictClassical && c.r.authFor(c.p).Verdict == rules.VerdictPSK {
		k.Notes = append(k.Notes, rules.NoteIKEv1PSK)
	}
	if needsEveryRound(k.Verdict) && mandatoryRound {
		k.Notes = append(k.Notes, rules.NoteAddKEResponder)
	}
	// The rounds of a PAN-OS gateway are optional without saying so.
	if c.ike && k.Verdict == rules.VerdictPQOptional && s.anyStd && panOS.property(c.p.Properties, "ake:optional-reason") != "" {
		k.Notes = append(k.Notes, rules.NoteAddKEFallback)
	}
}

// phase2 gives an IPsec phase 2 its verdicts (§4.4) and returns the phase 1s
// it takes them from, if any. Where it can send its traffic without encryption,
// that is its key exchange verdict, even when nothing is known of the phase 1:
// no key exchange protects that traffic.
func (r *pqcRun) phase2(p *Component) (KexResult, AuthResult, []*Component) {
	k, auth, phase1s := r.fromPhase1(p)
	if v := r.inClear(p); v != "" {
		k.Verdict, k.Reason, k.NISTCategory, k.Notes = v, "", 0, []string{}
	}
	return k, auth, phase1s
}

// ciphers are the primitives of an algorithm that encrypts, or may: one that the
// CBOM's tool did not recognise is unknown.
var ciphers = []string{"ae", "block-cipher", "stream-cipher", "unknown"}

// inClear returns the verdict of an IPsec phase 2 that can send its traffic
// without encryption, or "" when the CBOM lists no such option. Which algorithm a
// repeated bom-ref means is not known, so that verdict stays unknown.
func (r *pqcRun) inClear(p *Component) string {
	if r.touchesDuplicate(p) {
		return ""
	}
	if r.d.EncryptsNothing(p.subject()) {
		return rules.VerdictUnencrypted
	}
	none, other := false, false
	for _, ref := range slices.Concat(p.Refs, p.IKEEncr) {
		c := r.c.Get(ref)
		switch {
		case c == nil:
		case r.d.EncryptsNothing(c.subject()):
			none = true
		case slices.Contains(ciphers, c.Primitive):
			other = true
		}
	}
	switch {
	case none && other:
		return rules.VerdictEncryptionOptional
	case none:
		return rules.VerdictUnencrypted
	}
	return ""
}

// fromPhase1 gives an IPsec phase 2 that encrypts its verdicts, and returns the
// phase 1s it takes them from. A phase 2 takes its phase 1's verdict. In
// IKEv2 its first child SA is created in IKE_AUTH with keys from SK_d alone
// (RFC 7296 §2.17), so its own PFS and additional rounds protect only later
// child SAs. In IKEv1 its own PFS exchange is classical (RFC 9370 exists for
// IKEv2 only), so it cannot raise the verdict; a KEM or round recorded on an
// IKEv1 phase 2 is a contradiction. Several phase 1s must agree, unless the
// CBOM says that any one of them can create the keys (anyOf). When one of them
// is missing from the CBOM (model.UnknownPhase1), nothing is known.
//
// childless-ike (RFC 6023) can move the first child SA out of IKE_AUTH, into
// an exchange that uses the phase 2's own key exchange. That takes a peer
// that does it too, which one configuration does not show, so it is noted
// and never raises the verdict.
func (r *pqcRun) fromPhase1(p *Component) (KexResult, AuthResult, []*Component) {
	unknownAuth := func(reason string) AuthResult {
		return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: reason}
	}
	own := r.kexFor(p)
	fail := func(reason string, auth AuthResult) (KexResult, AuthResult, []*Component) {
		own.Verdict, own.Reason, own.NISTCategory, own.Notes = rules.VerdictUnknown, reason, 0, []string{}
		return own, auth, nil
	}
	if r.touchesDuplicate(p) {
		return fail("the phase 2 references a bom-ref that more than one component uses", unknownAuth("the phase 2 references a duplicated bom-ref"))
	}
	var parents []*Component
	for _, ref := range p.DependsOn {
		if c := r.c.Get(ref); c != nil && c.AssetType == "protocol" && c.ProtoType == "ike" && !slices.Contains(parents, c) {
			parents = append(parents, c)
		}
	}
	if len(parents) == 0 {
		return fail("the phase 1 is not in the CBOM", unknownAuth("the phase 1 is not in the CBOM"))
	}
	if p.Properties[model.PropIPsecPhase1] == model.UnknownPhase1 {
		const reason = "one of the phase 1s that can create its keys is not in the CBOM"
		return fail(reason, unknownAuth(reason))
	}
	choice := len(parents) > 1 && p.Properties[model.PropIPsecPhase1] == model.AnyPhase1
	if choice {
		slices.SortStableFunc(parents, func(a, b *Component) int { return strings.Compare(a.Name, b.Name) })
	}
	parent := parents[0]
	p1, auth := r.kexFor(parent), r.authFor(parent)
	if choice {
		p1, auth = r.anyOf(parents)
	} else {
		for _, other := range parents[1:] {
			o := r.kexFor(other)
			if oa := r.authFor(other); ikeVersion(other.ProtoVer) != ikeVersion(parent.ProtoVer) || o.Verdict != p1.Verdict || oa.Verdict != auth.Verdict || !sameSides(oa, auth) {
				return fail("the phase 2 depends on more than one phase 1, and they differ", unknownAuth("the phase 2 depends on more than one phase 1, and they differ"))
			}
			p1.NISTCategory = lowerCategory(p1.NISTCategory, o.NISTCategory)
		}
		parents = parents[:1]
	}
	if !slices.ContainsFunc(parents, func(c *Component) bool { return ikeVersion(c.ProtoVer) != "1" }) {
		hasKEM := slices.ContainsFunc(own.Options, func(o KexOption) bool { return o.Class != ClassClassical && o.Class != ClassUnrecognised })
		if len(own.Rounds) > 0 || hasKEM {
			return fail("an IKEv1 phase 2 records an RFC 9370 round or a KEM, which IKEv1 does not have", auth)
		}
	}
	if childlessMayHelp(parent, own.Verdict, p1.Verdict) {
		p1.Notes = append(slices.Clone(p1.Notes), rules.NoteChildlessIKE)
	}
	p1.Offered, p1.Rounds, p1.Options, p1.noOwn = own.Offered, own.Rounds, own.Options, own.noOwn
	return p1, auth, parents
}

// anyOf gives the verdicts of a phase 2 whose keys any one of several phase 1s
// can create (model.PropIPsecPhase1): IKEv2 with a fallback to IKEv1, or more
// than one gateway. Which one it is depends on the peer, or on an attacker who
// blocks the others. So its options are those of all of them, its key exchange
// verdict is the one that a single phase 1 with all these options would have,
// and its authentication is that of the weakest.
func (r *pqcRun) anyOf(phase1s []*Component) (KexResult, AuthResult) {
	auth := r.authFor(phase1s[0])
	for _, c := range phase1s[1:] {
		if a := r.authFor(c); authRank[a.Verdict] < authRank[auth.Verdict] {
			auth = a
		}
	}
	// KeyExchangeVerdicts runs from the best verdict to classical, then unknown.
	rank := func(verdict string) int { return slices.Index(rules.KeyExchangeVerdicts, verdict) }
	k := KexResult{Verdict: rules.VerdictPQ, Notes: []string{}}
	alone := false // some option has a NIST KEM and no classical exchange
	ppks := map[string]bool{}
	for _, c := range phase1s {
		p := r.kexFor(c)
		if p.Verdict == rules.VerdictUnknown {
			return KexResult{Verdict: rules.VerdictUnknown, Notes: []string{},
				Reason: "any one of its phase 1s can create its keys, and that of " + clip(c.Name, 80) + " is unknown: " + p.Reason}, auth
		}
		if rank(p.Verdict) > rank(k.Verdict) {
			k.Verdict = p.Verdict
		}
		alone = alone || p.Verdict == rules.VerdictPQ
		category := p.NISTCategory
		if p.Verdict == rules.VerdictOtherPQ { // some of its options may still have one
			for _, o := range p.Options {
				category = lowerCategory(category, o.NISTCategory)
			}
		}
		k.NISTCategory = lowerCategory(k.NISTCategory, category)
		k.PPK = p.PPK
		ppks[p.PPK] = true
		for _, n := range p.Notes {
			if !slices.Contains(k.Notes, n) {
				k.Notes = append(k.Notes, n)
			}
		}
	}
	someKey := ppks["required"] || ppks["optional"]
	switch {
	case len(ppks) == 1:
	case ppks[model.KexUnknown]:
		k.PPK = model.KexUnknown
	case someKey:
		k.PPK = "optional"
	default:
		k.PPK = ppkNotApplied
	}
	switch k.Verdict {
	case rules.VerdictHybrid:
		if alone {
			k.Verdict = rules.VerdictPQ
		}
	case rules.VerdictOtherPQ:
		k.NISTCategory = 0
	case rules.VerdictPQOptional, rules.VerdictClassical:
		k.Verdict = rules.VerdictClassical
		if k.NISTCategory > 0 || someKey {
			k.Verdict = rules.VerdictPQOptional
		}
	}
	if !needsEveryRound(k.Verdict) {
		k.Notes = slices.DeleteFunc(k.Notes, func(n string) bool { return n == rules.NoteAddKEResponder })
	}
	return k, auth
}

// needsEveryRound reports whether a verdict rests on the additional key
// exchanges of every connection.
func needsEveryRound(verdict string) bool {
	return verdict == rules.VerdictHybrid || verdict == rules.VerdictPQ || verdict == rules.VerdictOtherPQ
}

// lowerCategory is the lower one of two NIST categories, of which 0 is none.
func lowerCategory(a, b int) int {
	if a == 0 || b == 0 {
		return max(a, b)
	}
	return min(a, b)
}

// childlessMayHelp reports whether a phase 2 may be better protected than
// its phase 1's verdict says: the IKEv2 phase 1 has childless-ike enabled,
// and the phase 2's own key exchange has a post-quantum option and a better
// verdict than the phase 1's.
func childlessMayHelp(phase1 *Component, own, p1 string) bool {
	if ikeVersion(phase1.ProtoVer) != "2" || fortiOS.property(phase1.Properties, "childless-ike") != "enable" {
		return false
	}
	// KeyExchangeVerdicts runs from the best verdict to classical, then
	// unknown.
	rank := func(v string) int { return slices.Index(rules.KeyExchangeVerdicts, v) }
	return rank(own) < rank(rules.VerdictClassical) && rank(own) < rank(p1)
}

// authFor computes, once per protocol, its authentication verdict.
func (r *pqcRun) authFor(p *Component) AuthResult {
	if a, ok := r.auth[p]; ok {
		return a
	}
	a := r.computeAuth(p)
	r.auth[p] = a
	return a
}

func (r *pqcRun) computeAuth(p *Component) AuthResult {
	unknown := func(reason string) AuthResult {
		return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: reason}
	}
	none := unknown("no authentication is recorded, for example a certificate that is not in the backup")
	if r.touchesDuplicate(p) {
		return unknown("the protocol references a bom-ref that more than one component uses")
	}
	var certs []*Component
	for _, ref := range p.DependsOn {
		if c := r.c.Get(ref); c != nil && c.AssetType == "certificate" {
			certs = append(certs, c)
		}
	}
	switch p.ProtoType {
	case "ike":
		return combineSides(r.ikeLocal(p, certs), r.ikeRemote(p))
	case "tls":
		missing, where := missingCertificates(p, certs)
		if len(certs) == 0 {
			if len(missing) > 0 {
				return certsNotInBackup(p, missing, where)
			}
			if why := p.from.noCertificate(p); why != "" {
				return unknown(why)
			}
			return none
		}
		return withMissing(p, r.certAuth(certs, nil), missing, where)
	case "ssh":
		return r.sshAuth(p)
	}
	return none
}

// ikeLocal judges how this device authenticates an IKE tunnel: the
// certificates it depends on with its auth algorithms, else those
// algorithms, else its pre-shared key.
func (r *pqcRun) ikeLocal(p *Component, certs []*Component) AuthResult {
	unknown := func(reason string) AuthResult {
		return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: reason}
	}
	refs := p.IKEAuth
	if len(refs) == 0 && len(p.IKEKE) == 0 {
		refs = p.Refs // IKEv1 or unknown version: one cryptoRefArray
	}
	var algs []*Component
	psk := false
	for _, ref := range refs {
		c := r.c.Get(ref)
		switch {
		case c == nil:
		case c.MaterialType == "secret-key":
			psk = true
		case c.Primitive == "signature" || c.Primitive == "pke" || len(p.IKEAuth) > 0:
			algs = append(algs, c)
		}
	}
	missing, where := missingCertificates(p, certs)
	var a AuthResult
	switch {
	case len(certs) > 0:
		a = withMissing(p, r.certAuth(certs, algs), missing, where)
	case len(algs) > 0:
		a = r.algAuth(algs, nil)
		if a.Verdict == rules.VerdictPQ {
			a = unknown("a post-quantum key is recorded without its certificate, so its chain cannot be checked")
		}
		a = withMissing(p, a, missing, where)
	case psk:
		return AuthResult{Verdict: rules.VerdictPSK, Algorithms: []string{}}
	case len(missing) > 0:
		return certsNotInBackup(p, missing, where)
	default:
		return unknown("no authentication is recorded, for example a certificate that is not in the backup")
	}
	// A pre-shared key next to a public-key method: either is enough to
	// impersonate, so the weaker verdict holds; a post-quantum chain plus
	// a PSK is psk.
	if psk && a.Verdict == rules.VerdictPQ {
		a.Verdict, a.NISTCategory = rules.VerdictPSK, 0
	}
	return a
}

// ikeRemote judges how an IKE peer authenticates, from model.PropAuthRemote
// and model.PropAuthRemoteRefs. Without them (other tools, or cbom-netscan
// before 0.5.0) the peer's side is unknown. A remote pre-shared key is psk;
// a remote signature is classical only when a CA its certificate can chain to
// is classical, and otherwise unknown, since the peer's own certificate is
// never in a configuration; EAP is unknown.
func (r *pqcRun) ikeRemote(p *Component) AuthResult {
	method := p.Properties[model.PropAuthRemote]
	switch method {
	case "", model.AuthPSK, model.AuthSignature, model.AuthEAP, model.AuthUnknown:
	default:
		method = model.AuthUnknown // a value this version does not know
	}
	unknown := func(reason string) AuthResult {
		return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: reason, Method: method}
	}
	var refs []*Component
	for _, ref := range strings.Fields(p.Properties[model.PropAuthRemoteRefs]) {
		if c := r.c.Get(ref); c != nil {
			refs = append(refs, c)
		}
	}
	switch method {
	case "":
		return unknown("how the peer authenticates is not recorded (no " + model.PropAuthRemote + ")")
	case model.AuthPSK:
		for _, c := range refs {
			if c.MaterialType == "secret-key" {
				return AuthResult{Verdict: rules.VerdictPSK, Algorithms: []string{}, Method: method}
			}
		}
		return unknown("the peer's pre-shared key is not recorded")
	case model.AuthSignature:
		// The CA is taken as the trust anchor for the peer's certificate
		// (MAPPING.md §4.6): its own key bounds the peer, not the signature
		// on it. Of several CAs, any one will do, for an impostor too.
		cas := slices.DeleteFunc(refs, func(c *Component) bool { return c.AssetType != "certificate" })
		can := "must"
		if len(cas) > 1 {
			can = "can"
		}
		for _, c := range cas {
			var key *Component
			if m := r.c.Get(c.CertKey); m != nil {
				key = r.c.Get(m.MaterialAlg)
			}
			if key == nil {
				continue
			}
			if class, _ := r.algClass(key); class == rules.VerdictClassical {
				return AuthResult{Verdict: rules.VerdictClassical, Algorithms: []string{clip(key.Name, 80)}, Certificates: []string{clip(c.Name, 80)}, Method: method,
					Reason: fmt.Sprintf("the peer's certificate %s chain to %s, whose key is classical", can, clip(c.Name, 80))}
			}
		}
		return unknown("the peer's certificate is not in the configuration")
	case model.AuthEAP:
		return unknown("the peer authenticates with EAP, whose method is not in the configuration")
	}
	return unknown("how the peer authenticates is not known")
}

// missingCertificates returns the certificate names the configuration gives
// p that no certificate it depends on has, and where the names are set, such
// as "line 146" or "a firmware default". A certificate component is named as
// its platform names it, such as "FortiOS certificate local NAME", with a
// scope suffix such as " (global)"; the names it covers are removed from the
// configured list, word by word, so a name with spaces is matched too. A name
// that cannot be matched counts as missing, which makes the verdict unknown,
// never better.
func missingCertificates(p *Component, certs []*Component) (missing []string, where string) {
	on := p.from
	if on == nil {
		return nil, ""
	}
	var key string
	for _, k := range on.ownCertificates {
		if strings.TrimSpace(on.property(p.Properties, k+":value")) != "" {
			key = k
			break
		}
	}
	if key == "" {
		return nil, ""
	}
	found := map[string]int{} // the words of the certificates' names, and how often
	for _, c := range certs {
		if name, ok := strings.CutPrefix(c.Name, on.certificate); ok {
			for _, w := range strings.Fields(strings.TrimSuffix(name, scopeSuffix(name))) {
				found[w]++
			}
		}
	}
	for _, w := range strings.Fields(on.property(p.Properties, key+":value")) {
		if found[w] == 0 {
			missing = append(missing, w)
		} else {
			found[w]--
		}
	}
	switch {
	case on.property(p.Properties, key+":source") == "default":
		where = "a firmware default"
	case on.property(p.Properties, key+":line") != "":
		where = "line " + on.property(p.Properties, key+":line")
	}
	if s := on.property(p.Properties, "scope"); s != "" {
		if where != "" {
			where += ", "
		}
		where += s
	}
	return missing, where
}

// scopeSuffix returns the trailing " (...)" groups of a certificate
// component's name that cbom-netscan adds: a scope such as " (global)",
// " (vdom branch)" or " (vsys vsys2)", and " (line N)" for a split duplicate.
func scopeSuffix(name string) string {
	out := ""
	for {
		i := strings.LastIndex(name, " (")
		if i < 0 || !strings.HasSuffix(name, ")") {
			return out
		}
		inner := name[i+2 : len(name)-1]
		if inner != "global" && !slices.ContainsFunc([]string{"vdom ", "vsys ", "line "}, func(s string) bool { return strings.HasPrefix(inner, s) }) {
			return out
		}
		out = name[i:] + out
		name = name[:i]
	}
}

// certsNotInBackup is the authentication of a protocol p whose configured
// certificates are all missing from the backup: unknown, naming them.
func certsNotInBackup(p *Component, missing []string, where string) AuthResult {
	return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: missingText(missing, where, ""),
		Notes: []string{p.from.missingNote}}
}

// withMissing takes the verdict from the certificates found and adds the
// missing ones. A missing certificate could have any key, so a verdict better
// than unknown (post-quantum) becomes unknown; classical or unknown stays,
// since a missing certificate cannot make it better. The reason names the
// missing ones in either case.
func withMissing(p *Component, a AuthResult, missing []string, where string) AuthResult {
	if len(missing) == 0 {
		return a
	}
	switch {
	case a.Verdict == rules.VerdictPQ || a.Verdict == rules.VerdictPSK:
		a = AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{},
			Reason: missingText(missing, where, ", so the post-quantum keys of the others do not settle it")}
	case a.Reason != "":
		a.Reason += "; " + missingText(missing, where, "")
	default:
		a.Reason = missingText(missing, where, "")
	}
	if !slices.Contains(a.Notes, p.from.missingNote) {
		a.Notes = append(a.Notes, p.from.missingNote)
	}
	return a
}

// missingText says which configured certificates are not in the backup, such
// as `the certificate "Fortinet_Factory" it names (line 146) is not in the
// backup`.
func missingText(missing []string, where, tail string) string {
	q := make([]string, len(missing))
	for i, m := range missing {
		q[i] = strconv.Quote(clip(m, 80))
	}
	what := "the certificate " + q[0] + " it names"
	verb := "is"
	if len(q) > 1 {
		what = "the certificates " + strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1] + " it names"
		verb = "are"
	}
	if where == "a firmware default" {
		what = strings.Replace(what, " it names", ", a firmware default,", 1)
	} else if where != "" {
		what += " (" + where + ")"
	}
	return what + " " + verb + " not in the backup" + tail
}

// authRank orders the authentication verdicts, the weakest first.
var authRank = map[string]int{rules.VerdictClassical: 0, rules.VerdictUnknown: 1, rules.VerdictPSK: 2, rules.VerdictPQ: 3}

// combineSides gives an IKE tunnel's verdict from its two directions. RFC
// 7296 §2.15 lets each side authenticate with its own method and keys; since
// impersonating either side is enough, the weaker holds: classical, then
// unknown, then psk, then pq. The peer's side is never pq.
func combineSides(local, remote AuthResult) AuthResult {
	out := local
	if authRank[remote.Verdict] < authRank[local.Verdict] {
		out = remote
		out.Method = ""
	}
	out.Local, out.Remote = &local, &remote
	out.Notes = nil
	for _, n := range append(slices.Clone(local.Notes), remote.Notes...) {
		if !slices.Contains(out.Notes, n) {
			out.Notes = append(out.Notes, n)
		}
	}
	return out
}

// sameSides reports whether two IKE results agree on each direction.
func sameSides(a, b AuthResult) bool {
	side := func(x *AuthResult) string {
		if x == nil {
			return ""
		}
		return x.Verdict
	}
	return side(a.Local) == side(b.Local) && side(a.Remote) == side(b.Remote)
}

// sshAuth judges SSH by its host-key algorithms: a signature algorithm, or the
// key alone where that is all the configuration says, as for RSA in PAN-OS.
func (r *pqcRun) sshAuth(p *Component) AuthResult {
	unknown := func(reason string) AuthResult {
		return AuthResult{Verdict: rules.VerdictUnknown, Algorithms: []string{}, Reason: reason}
	}
	none := unknown("no authentication is recorded, for example a certificate that is not in the backup")
	var keys []*Component
	unrecognised := false
	for _, ref := range p.Refs {
		c := r.c.Get(ref)
		switch {
		case c == nil:
		case c.Primitive == "signature" || c.Primitive == "pke":
			keys = append(keys, c)
		case c.Primitive == "unknown" || c.Primitive == "" || c.Primitive == "other":
			unrecognised = true // might be a host-key algorithm
		}
	}
	if len(keys) == 0 {
		if why := p.from.noHostKey(p); why != "" {
			return unknown(why)
		}
		return none
	}
	a := r.algAuth(keys, nil)
	if a.Verdict == rules.VerdictPQ && unrecognised {
		a = unknown("an algorithm the CBOM does not recognise may be a host-key algorithm")
	}
	return a
}

// algClass says whether an authentication algorithm is post-quantum (with
// its category), classical, or not recognised. Classical algorithms are
// recognised from a list, not from a quantum level a tool may default to 0.
// A listed post-quantum signature recorded as something other than a
// signature is a contradiction.
func (r *pqcRun) algClass(c *Component) (string, int) {
	if s, ok := r.d.Signature(c.OID, c.Name); ok {
		if c.Primitive != "signature" {
			return rules.VerdictUnknown, 0
		}
		return rules.VerdictPQ, s.Category
	}
	if r.d.IsClassical(c.OID, c.Name) {
		return rules.VerdictClassical, 0
	}
	return rules.VerdictUnknown, 0
}

// algAuth judges a list of authentication algorithms: any classical one
// makes the whole classical; otherwise any unrecognised one makes it
// unknown; otherwise, if incomplete says why a certificate chain is not fully
// recorded, unknown too; otherwise it is post-quantum.
func (r *pqcRun) algAuth(algs []*Component, incomplete error) AuthResult {
	a := AuthResult{Algorithms: []string{}}
	var classical, unknownAlg bool
	var unknownName string
	named := map[string]bool{}
	for _, c := range algs {
		if n := clip(c.Name, 80); !named[n] {
			named[n] = true
			a.Algorithms = append(a.Algorithms, n)
		}
		switch class, cat := r.algClass(c); class {
		case rules.VerdictClassical:
			classical = true
		case rules.VerdictPQ:
			if a.NISTCategory == 0 || cat < a.NISTCategory {
				a.NISTCategory = cat
			}
		default:
			if !unknownAlg {
				unknownName = c.Name
			}
			unknownAlg = true
		}
	}
	switch {
	case classical:
		a.Verdict, a.NISTCategory = rules.VerdictClassical, 0
	case unknownAlg:
		a.Verdict, a.NISTCategory, a.Reason = rules.VerdictUnknown, 0, fmt.Sprintf("%s is not a recognised authentication algorithm", clip(unknownName, 80))
	case incomplete != nil:
		a.Verdict, a.NISTCategory, a.Reason = rules.VerdictUnknown, 0, incomplete.Error()
	case len(algs) == 0:
		a.Verdict, a.Reason = rules.VerdictUnknown, "no authentication algorithm is recorded"
	default:
		a.Verdict = rules.VerdictPQ
	}
	return a
}

// certAuth judges certificate authentication: the given algorithms (an IKE
// tunnel's auth transforms) together with each certificate's key and the key
// and signature of every certificate up to a self-signed one, since forging
// any signature on the way is enough to impersonate. A classical algorithm
// anywhere makes it classical; a post-quantum verdict needs the whole chain
// in the CBOM. Missing pieces mark the chain incomplete; they do not hide a
// classical algorithm found elsewhere.
func (r *pqcRun) certAuth(certs, extra []*Component) AuthResult {
	r.indexSubjects()
	w := chainWalk{algs: slices.Clone(extra)}
	var names []string
	for _, leaf := range certs {
		names = append(names, clip(leaf.Name, 80))
		r.walkChain(leaf, &w)
	}
	a := r.algAuth(w.algs, w.incomplete)
	a.Certificates = names
	return a
}

// chainWalk collects the algorithms of the certificate chains walked, and
// the first reason a chain is incomplete.
type chainWalk struct {
	algs       []*Component
	incomplete error
}

// note records why a chain is incomplete, unless a reason is already known.
func (w *chainWalk) note(format string, args ...any) {
	if w.incomplete == nil {
		w.incomplete = fmt.Errorf(format, args...)
	}
}

// indexSubjects indexes the certificates by subject name, once.
func (r *pqcRun) indexSubjects() {
	if r.bySubject != nil {
		return
	}
	r.bySubject = map[string][]*Component{}
	for _, c := range r.c.Components {
		if c.AssetType == "certificate" && c.CertSubject != "" {
			r.bySubject[c.CertSubject] = append(r.bySubject[c.CertSubject], c)
		}
	}
}

// walkChain adds the key of every certificate from leaf up to a
// self-signed one, and every signature on the way.
func (r *pqcRun) walkChain(leaf *Component, w *chainWalk) {
	seen := map[*Component]bool{}
	cur := leaf
	for depth := 0; ; depth++ {
		seen[cur] = true
		r.addCertKey(cur, w)
		if cur.CertSubject != "" && cur.CertSubject == cur.CertIssuer {
			return // self-signed: the trust anchor
		}
		if sig := r.c.Get(cur.CertSigAlg); sig != nil {
			w.algs = append(w.algs, sig)
		} else {
			w.note("the signature algorithm of %s is not recorded", clip(cur.Name, 80))
		}
		next, ok := r.issuer(cur, seen, depth, w)
		if !ok {
			return
		}
		cur = next
	}
}

// addCertKey adds the algorithm of a certificate's key.
func (r *pqcRun) addCertKey(cert *Component, w *chainWalk) {
	var key *Component
	if m := r.c.Get(cert.CertKey); m != nil {
		key = r.c.Get(m.MaterialAlg)
	}
	if key != nil {
		w.algs = append(w.algs, key)
	} else {
		w.note("the key of %s is not recorded", clip(cert.Name, 80))
	}
}

// issuer is the one certificate that issued cert, at depth in the chain.
// ok is false when the chain above it is not recorded, or cannot be
// followed: several certificates have the issuer's name, the chain loops,
// or it is longer than maxChain.
func (r *pqcRun) issuer(cert *Component, seen map[*Component]bool, depth int, w *chainWalk) (next *Component, ok bool) {
	issuers := r.bySubject[cert.CertIssuer]
	if cert.CertIssuer == "" || len(issuers) == 0 {
		w.note("the certificate chain above %s is not recorded", clip(cert.Name, 80))
		return nil, false
	}
	if len(issuers) > 1 || seen[issuers[0]] || depth+1 >= maxChain {
		w.note("the certificate chain above %s cannot be followed", clip(cert.Name, 80))
		return nil, false
	}
	return issuers[0], true
}
