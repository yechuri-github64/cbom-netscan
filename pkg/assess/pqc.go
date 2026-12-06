// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// The pqc verdict logic (docs/proposals/assess.md §4). It reads the
// CycloneDX fields and the vendor-neutral cbom-netscan:kex: properties
// (MAPPING.md §4.5); where they do not settle a verdict, the verdict is
// unknown, never a guess. A wrong post-quantum verdict either way is a
// security bug (docs/PLAN.md §7 S13).

// ProtocolResult is the pqc verdict for one protocol component.
type ProtocolResult struct {
	BOMRef         string     `json:"bomRef"`
	Name           string     `json:"name"`
	Type           string     `json:"type"`
	Version        string     `json:"version,omitempty"`
	KeyExchange    KexResult  `json:"keyExchange"`
	Authentication AuthResult `json:"authentication"`
	// FromPhase1 and FromPhase1Ref name the phase 1 whose verdict an IPsec
	// phase 2 takes (§4.4), when it does.
	FromPhase1    string     `json:"fromPhase1,omitempty"`
	FromPhase1Ref string     `json:"fromPhase1Ref,omitempty"`
	Lines         *LineRange `json:"lines,omitempty"`
	// Defaults names the firmware defaults table the protocol's settings
	// come from, when the CBOM records one and no line is configured.
	Defaults string `json:"defaults,omitempty"`
}

// LineRange is the first and last configuration line of a protocol.
type LineRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

// KexResult is the key exchange verdict of a protocol.
type KexResult struct {
	Verdict      string `json:"verdict"`
	Label        string `json:"label"`
	NISTCategory int    `json:"nistCategory,omitempty"`
	// Offered are the options as recorded (kex:options), Rounds the RFC 9370
	// additional rounds; Options are the combinations a peer can negotiate.
	Offered []string    `json:"offered,omitempty"`
	Rounds  [][]string  `json:"additionalRounds,omitempty"`
	PPK     string      `json:"ppk,omitempty"`
	Options []KexOption `json:"options"`
	Notes   []string    `json:"notes"`
	Reason  string      `json:"reason,omitempty"`
	noOwn   bool        // a phase 2 without PFS: no key exchange of its own
}

// KexOption is one combination a peer can negotiate.
type KexOption struct {
	Algorithms   []string `json:"algorithms"`
	Class        string   `json:"class"` // pq, hybrid, classical, other-kem, or unrecognised
	NISTCategory int      `json:"nistCategory,omitempty"`
}

// AuthResult is the authentication verdict of a protocol.
type AuthResult struct {
	Verdict      string   `json:"verdict"`
	Label        string   `json:"label"`
	NISTCategory int      `json:"nistCategory,omitempty"`
	Algorithms   []string `json:"algorithms"`
	Certificates []string `json:"certificates,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

const (
	// maxOptions bounds the combinations of an IKEv2 tunnel's groups and
	// additional rounds; maxNames the length of one recorded list. A crafted
	// CBOM cannot make either explode.
	maxOptions = 4096
	maxNames   = 256
	// maxChain bounds a certificate chain walk.
	maxChain = 8
)

// piece is what one option, or part of one, contributes.
type piece struct {
	std       bool // a NIST-standardised post-quantum KEM
	classical bool // a classical key exchange
	other     bool // a post-quantum KEM that is not a NIST standard
	unrec     bool // something not recognised
	// cat is the strongest category of its standard KEMs, 0 if none: an
	// attacker has to break every KEM in one option.
	cat    int
	names  []string
	others []string // names of the other KEMs
	why    string   // for unrec: why
}

func (p piece) add(q piece) piece {
	p.std, p.classical, p.other, p.unrec = p.std || q.std, p.classical || q.classical, p.other || q.other, p.unrec || q.unrec
	p.cat = max(p.cat, q.cat)
	p.names = append(slices.Clone(p.names), q.names...)
	p.others = append(slices.Clone(p.others), q.others...)
	if p.why == "" {
		p.why = q.why
	}
	return p
}

func (p piece) class() string {
	switch {
	case p.unrec:
		return "unrecognised"
	case p.std && p.classical:
		return "hybrid"
	case p.std:
		return "pq"
	case p.other && !p.classical:
		return "other-kem"
	}
	return "classical"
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
}

// runPQC gives every protocol component its verdicts, ordered by name and
// bom-ref.
func runPQC(c *CBOM, rs *rules.RuleSet) []ProtocolResult {
	r := &pqcRun{
		c: c, d: rs.PQC,
		own:   c.Generator == "cbom-netscan" || strings.HasPrefix(c.Generator, "cbom-netscan "),
		kex:   map[*Component]KexResult{},
		auth:  map[*Component]AuthResult{},
		names: map[*Component]map[string][]*Component{},
	}
	out := []ProtocolResult{}
	for _, comp := range c.Components {
		if comp.AssetType != "protocol" {
			continue
		}
		res := ProtocolResult{BOMRef: comp.Ref, Name: comp.Name, Type: comp.ProtoType, Version: comp.ProtoVer}
		if comp.ProtoType == "ipsec" {
			var parent *Component
			res.KeyExchange, res.Authentication, parent = r.phase2(comp)
			if parent != nil {
				res.FromPhase1, res.FromPhase1Ref = parent.Name, parent.Ref
			}
		} else {
			res.KeyExchange, res.Authentication = r.kexFor(comp), r.authFor(comp)
		}
		res.KeyExchange.Label = rules.Label(r.d.KeyExchange, res.KeyExchange.Verdict)
		res.Authentication.Label = rules.Label(r.d.Authentication, res.Authentication.Verdict)
		res.Lines, res.Defaults = lines(comp)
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

// classify says what an algorithm component contributes to a key exchange.
// Its identity (OID, or name without one) decides before its primitive: a
// standard KEM's OID on a component that is not a KEM is a contradiction,
// not a classical exchange. A combiner's parts are followed one level only,
// so a reference cycle cannot loop.
func (r *pqcRun) classify(comp *Component, depth int) piece {
	name := clip(comp.Name, 80)
	if a, ok := r.d.KEM(comp.OID, comp.Name); ok && comp.OID != "" && comp.Primitive != "kem" {
		return piece{unrec: true, names: []string{comp.Name}, why: fmt.Sprintf("%s has the OID of %s but is not recorded as a KEM", name, a.Name)}
	}
	switch comp.Primitive {
	case "kem":
		if a, ok := r.d.KEM(comp.OID, comp.Name); ok {
			return piece{std: true, cat: a.Category, names: []string{comp.Name}}
		}
		return piece{other: true, names: []string{comp.Name}, others: []string{comp.Name}}
	case "key-agree":
		return piece{classical: true, names: []string{comp.Name}}
	case "combiner":
		unrec := piece{unrec: true, names: []string{comp.Name}, why: fmt.Sprintf("the parts of %s are not recorded or not recognised", name)}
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
		p.names = []string{comp.Name}
		return p
	}
	return piece{unrec: true, names: []string{comp.Name}, why: fmt.Sprintf("%s is not a recognised key exchange", name)}
}

// keyExchangeComponents are the algorithms a protocol references for key
// exchange, and the parts of the combiners among them.
func (r *pqcRun) keyExchangeComponents(p *Component) []*Component {
	var out []*Component
	seen := map[*Component]bool{}
	add := func(c *Component) {
		if c != nil && c.AssetType == "algorithm" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, ref := range append(slices.Clone(p.Refs), p.IKEKE...) {
		c := r.c.Get(ref)
		add(c)
		if c != nil && c.Primitive == "combiner" {
			for _, part := range c.DependsOn {
				add(r.c.Get(part))
			}
		}
	}
	return out
}

// resolve turns an option name from a kex: property into what it
// contributes, looking only among the protocol's own references.
func (r *pqcRun) resolve(p *Component, name string) piece {
	if name == model.KexUnknown {
		return piece{unrec: true, names: []string{name}, why: "an option is not recognised by the tool that made the CBOM"}
	}
	idx, ok := r.names[p]
	if !ok {
		idx = map[string][]*Component{}
		for _, c := range r.keyExchangeComponents(p) {
			idx[c.Name] = append(idx[c.Name], c)
		}
		r.names[p] = idx
	}
	if found := idx[name]; len(found) == 1 {
		return r.classify(found[0], 0)
	}
	return piece{unrec: true, names: []string{name}, why: fmt.Sprintf("option %s matches %d of the protocol's components, not one", clip(name, 80), len(idx[name]))}
}

// kexFor computes, once per protocol, its own key exchange verdict.
func (r *pqcRun) kexFor(p *Component) KexResult {
	if k, ok := r.kex[p]; ok {
		return k
	}
	k := r.computeKex(p)
	r.kex[p] = k
	return k
}

func (r *pqcRun) computeKex(p *Component) KexResult {
	k := KexResult{Options: []KexOption{}, Notes: []string{}}
	ike, ipsec := p.ProtoType == "ike", p.ProtoType == "ipsec"
	legacyTLS := p.ProtoType == "tls" && slices.Contains([]string{"1.0", "1.1", "1.2"}, p.ProtoVer)

	// unknown ends with an unknown verdict, unless a required RFC 8784 PPK
	// protects whatever is negotiated.
	unknown := func(reason string) KexResult {
		if k.PPK == "required" {
			k.Verdict, k.Reason = "ppk", ""
			k.Notes = append(k.Notes, "ppk")
			return k
		}
		k.Verdict, k.Reason = "unknown", reason
		return k
	}

	// RFC 8784 PPKs belong to an IKE SA, RFC 9370 rounds to IKEv2 and its
	// child SAs; on anything else the properties are contradictions.
	ppk, hasPPK := p.Properties[model.PropKexPPK]
	var roundProps []string
	for n := 1; n <= 7; n++ {
		if v, ok := p.Properties[model.PropKexAdditional(n)]; ok {
			roundProps = append(roundProps, v)
		}
	}
	switch {
	case hasPPK && !ike && !ipsec:
		return unknown("an RFC 8784 post-quantum preshared key is recorded on a protocol that is not IKE")
	case hasPPK && ike && !slices.Contains([]string{"required", "optional", model.KexUnknown}, ppk):
		return unknown("the recorded RFC 8784 post-quantum preshared key setting is not recognised")
	case hasPPK && ike:
		k.PPK = ppk // a phase 2's own PPK property is ignored: the PPK belongs to its IKE SA
	}
	if len(roundProps) > 0 && !ike && !ipsec {
		return unknown("RFC 9370 additional key exchanges are recorded on a protocol that is not IKE or IPsec")
	}
	if len(roundProps) > 0 && ike && p.ProtoVer == "1" {
		return unknown("RFC 9370 additional key exchanges are recorded on an IKEv1 tunnel")
	}

	var initial []piece
	var rounds [][]piece
	if v, ok := p.Properties[model.PropKexOptions]; ok {
		k.Offered = strings.Fields(v)
		if len(k.Offered) > maxNames {
			return unknown(fmt.Sprintf("more than %d key exchange options are recorded", maxNames))
		}
		if len(k.Offered) == 1 && k.Offered[0] == model.KexNone {
			k.noOwn = true
			k.Verdict, k.Reason = "unknown", "the protocol records no key exchange of its own"
			return k
		}
		for _, name := range k.Offered {
			initial = append(initial, r.resolve(p, name))
		}
		for n, v := range roundProps {
			names := strings.Fields(v)
			if len(names) > maxNames {
				return unknown(fmt.Sprintf("more than %d options are recorded for an additional round", maxNames))
			}
			k.Rounds = append(k.Rounds, names)
			var round []piece
			for _, name := range names {
				if name == model.KexNone {
					round = append(round, piece{names: []string{}})
					continue
				}
				round = append(round, r.resolve(p, name))
			}
			if len(round) == 0 {
				round = []piece{{unrec: true, why: fmt.Sprintf("additional round %d lists no option", n+1)}}
			}
			rounds = append(rounds, round)
		}
	} else {
		comps := r.keyExchangeComponents(p)
		hasPQ := slices.ContainsFunc(comps, func(c *Component) bool { return c.Primitive == "kem" || c.Primitive == "combiner" })
		switch {
		case legacyTLS && hasPQ:
			return unknown("TLS 1.2 and below have no KEM key exchange, but the CBOM records one")
		case legacyTLS:
			// Whatever TLS 1.2 or below negotiates is classical.
			k.Verdict = "classical"
			return k
		case r.own:
			// cbom-netscan records kex:options wherever it knows them.
			return unknown("the CBOM does not record the key exchange options")
		case hasPQ:
			return unknown("the CBOM lists post-quantum or hybrid key exchange but not which options a peer can choose (no cbom-netscan:kex:options)")
		}
		// Another tool's CBOM whose key exchange references are all
		// classical: each is an option.
		for _, c := range comps {
			if c.Primitive == "key-agree" {
				k.Offered = append(k.Offered, c.Name)
				initial = append(initial, r.classify(c, 0))
			}
		}
		if len(initial) == 0 {
			return unknown("the CBOM does not record the key exchange")
		}
	}

	options := make([]piece, len(initial))
	copy(options, initial)
	for _, round := range rounds {
		if len(options)*len(round) > maxOptions {
			return unknown(fmt.Sprintf("more than %d combinations of key exchange options", maxOptions))
		}
		next := make([]piece, 0, len(options)*len(round))
		for _, o := range options {
			for _, choice := range round {
				next = append(next, o.add(choice))
			}
		}
		options = next
	}

	allStd, anyStd, anyAlone, anyUnrec, anyOther, mandatoryRound := len(options) > 0, false, false, false, false, false
	cat, why := 0, ""
	for _, o := range options {
		k.Options = append(k.Options, KexOption{Algorithms: o.names, Class: o.class(), NISTCategory: o.cat})
		anyOther = anyOther || o.other
		switch {
		case o.unrec:
			anyUnrec = true
			if why == "" {
				why = o.why
			}
		case o.std:
			anyStd = true
			anyAlone = anyAlone || !o.classical
			if cat == 0 || o.cat < cat {
				cat = o.cat
			}
		default:
			allStd = false
		}
	}
	for _, round := range k.Rounds {
		mandatoryRound = mandatoryRound || !slices.Contains(round, model.KexNone)
	}

	switch {
	case anyUnrec || len(options) == 0:
		if why == "" {
			why = "the CBOM does not record the key exchange"
		}
		return unknown(why)
	case legacyTLS && (anyStd || anyOther):
		return unknown("TLS 1.2 and below have no KEM key exchange, but the CBOM records one")
	case allStd && anyAlone:
		k.Verdict = "pq"
	case allStd:
		k.Verdict = "hybrid"
	case k.PPK == "required":
		k.Verdict = "ppk"
	case k.PPK == model.KexUnknown:
		return unknown("whether an RFC 8784 post-quantum preshared key applies is not known (the IKE version is unknown)")
	case anyStd || k.PPK == "optional":
		k.Verdict = "pq-offered"
	default:
		k.Verdict = "classical"
	}

	// In IKEv1, the pre-shared key is an input to the key derivation
	// (RFC 8784 §1), so a PSK tunnel's keys depend on it.
	if ike && (k.Verdict == "classical" || k.Verdict == "pq-offered") && r.authFor(p).Verdict == "psk" {
		switch p.ProtoVer {
		case "1":
			k.Verdict = "ppk"
			k.Notes = append(k.Notes, "ikev1-psk")
		case "":
			return unknown("the IKE version is unknown; with IKEv1, the pre-shared key would be an input to the key derivation")
		}
	}

	k.NISTCategory = cat
	if anyAlone {
		k.Notes = append(k.Notes, "mlkem-alone")
	}
	if cat == 1 {
		k.Notes = append(k.Notes, "lowest-category")
	}
	if anyOther {
		k.Notes = append(k.Notes, "other-kem")
	}
	if k.PPK == "required" || k.PPK == "optional" {
		k.Notes = append(k.Notes, "ppk")
	}
	if (k.Verdict == "hybrid" || k.Verdict == "pq") && mandatoryRound {
		k.Notes = append(k.Notes, "addke-responder")
	}
	return k
}

// kexRank orders verdicts for combining an IKEv1 phase 2 with its phase 1:
// the protected ones (pq, hybrid; ppk, which needs a strong key, just
// below), then pq-offered, then classical. unknown is handled apart.
var kexRank = map[string]int{"pq": 4, "hybrid": 4, "ppk": 3, "pq-offered": 2, "classical": 1}

// phase2 gives an IPsec phase 2 its verdicts (§4.4) and returns the phase 1
// it takes them from, if any. An IKEv2 phase 2 takes its phase 1's verdict:
// the first child SA is created in IKE_AUTH with keys from SK_d alone, so
// its own PFS and additional rounds protect only later child SAs. An IKEv1
// phase 2 takes the better of its phase 1's and its own, since Quick Mode
// mixes its PFS exchange into every SA's keys. With the IKE version unknown,
// the IKEv2 rule applies, so no protection is claimed that may be missing.
func (r *pqcRun) phase2(p *Component) (KexResult, AuthResult, *Component) {
	var parents []*Component
	for _, ref := range p.DependsOn {
		if c := r.c.Get(ref); c != nil && c.AssetType == "protocol" && c.ProtoType == "ike" && !slices.Contains(parents, c) {
			parents = append(parents, c)
		}
	}
	own := r.kexFor(p)
	unknownAuth := func(reason string) AuthResult {
		return AuthResult{Verdict: "unknown", Algorithms: []string{}, Reason: reason}
	}
	if len(parents) == 0 {
		own.Verdict, own.Reason, own.NISTCategory, own.Notes = "unknown", "the phase 1 is not in the CBOM", 0, []string{}
		return own, unknownAuth("the phase 1 is not in the CBOM"), nil
	}
	parent := parents[0]
	p1, auth := r.kexFor(parent), r.authFor(parent)
	for _, other := range parents[1:] {
		if r.kexFor(other).Verdict != p1.Verdict {
			own.Verdict, own.Reason, own.NISTCategory, own.Notes = "unknown", "the phase 2 depends on more than one phase 1, with different verdicts", 0, []string{}
			return own, unknownAuth("the phase 2 depends on more than one phase 1"), nil
		}
	}
	take := func(k KexResult) (KexResult, AuthResult, *Component) {
		k.Offered, k.Rounds, k.Options, k.noOwn = own.Offered, own.Rounds, own.Options, own.noOwn
		return k, auth, parent
	}
	if parent.ProtoVer != "1" {
		return take(p1)
	}
	switch {
	case own.noOwn:
		return take(p1)
	case own.Verdict == "unknown":
		if kexRank[p1.Verdict] >= 3 {
			return take(p1)
		}
		own.Reason = "neither the phase 1 nor the phase 2's own key exchange is known to be protected"
		return own, auth, nil
	case p1.Verdict == "unknown":
		if kexRank[own.Verdict] >= 3 {
			return own, auth, nil
		}
		own.Verdict, own.NISTCategory, own.Notes = "unknown", 0, []string{}
		own.Reason = "the phase 1's key exchange is unknown, and the phase 2's own is not protected"
		return own, auth, nil
	case kexRank[p1.Verdict] > kexRank[own.Verdict]:
		return take(p1)
	}
	return own, auth, nil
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
	none := AuthResult{Verdict: "unknown", Algorithms: []string{}, Reason: "no authentication is recorded, for example a certificate that is not in the backup"}
	var certs []*Component
	for _, ref := range p.DependsOn {
		if c := r.c.Get(ref); c != nil && c.AssetType == "certificate" {
			certs = append(certs, c)
		}
	}
	switch p.ProtoType {
	case "ike":
		refs := p.IKEAuth
		if len(refs) == 0 && len(p.IKEKE) == 0 {
			refs = p.Refs // IKEv1 or unknown version: one cryptoRefArray
		}
		var items []*Component
		for _, ref := range refs {
			c := r.c.Get(ref)
			if c == nil {
				continue
			}
			if c.MaterialType == "secret-key" {
				return AuthResult{Verdict: "psk", Algorithms: []string{}}
			}
			if c.Primitive == "signature" || c.Primitive == "pke" || len(p.IKEAuth) > 0 {
				items = append(items, c)
			}
		}
		if len(certs) > 0 {
			return r.certAuth(certs)
		}
		if len(items) == 0 {
			return none
		}
		return r.algAuth(items, nil)
	case "tls":
		if len(certs) == 0 {
			return none
		}
		return r.certAuth(certs)
	case "ssh":
		var keys []*Component
		unrecognised := false
		for _, ref := range p.Refs {
			c := r.c.Get(ref)
			switch {
			case c == nil:
			case c.Primitive == "signature":
				keys = append(keys, c)
			case c.Primitive == "unknown" || c.Primitive == "":
				unrecognised = true // might be a host-key algorithm
			}
		}
		if len(keys) == 0 {
			return none
		}
		a := r.algAuth(keys, nil)
		if a.Verdict == "pq" && unrecognised {
			a.Verdict, a.NISTCategory, a.Reason = "unknown", 0, "an algorithm the CBOM does not recognise may be a host-key algorithm"
		}
		return a
	}
	return none
}

// algClass says whether an authentication algorithm is post-quantum (with
// its category), classical, or not recognised. Classical algorithms are
// recognised from a list, not from a quantum level a tool may default to 0.
func (r *pqcRun) algClass(c *Component) (string, int) {
	if s, ok := r.d.Signature(c.OID, c.Name); ok {
		return "pq", s.Category
	}
	if r.d.IsClassical(c.OID, c.Name) {
		return "classical", 0
	}
	return "unknown", 0
}

// algAuth judges a list of authentication algorithms: any classical one
// makes the whole classical; otherwise any unrecognised one makes it
// unknown; otherwise, if incomplete says why a certificate chain is not fully
// recorded, unknown too; otherwise it is post-quantum.
func (r *pqcRun) algAuth(algs []*Component, incomplete error) AuthResult {
	a := AuthResult{Algorithms: []string{}}
	var classical, unknownAlg bool
	var unknownName string
	for _, c := range algs {
		if !slices.Contains(a.Algorithms, c.Name) {
			a.Algorithms = append(a.Algorithms, c.Name)
		}
		switch class, cat := r.algClass(c); class {
		case "classical":
			classical = true
		case "pq":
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
		a.Verdict, a.NISTCategory = "classical", 0
	case unknownAlg:
		a.Verdict, a.NISTCategory, a.Reason = "unknown", 0, fmt.Sprintf("%s is not a recognised authentication algorithm", clip(unknownName, 80))
	case incomplete != nil:
		a.Verdict, a.NISTCategory, a.Reason = "unknown", 0, incomplete.Error()
	default:
		a.Verdict = "pq"
	}
	return a
}

// certAuth judges certificate authentication: each certificate's key, and
// the key and signature of every certificate up to a self-signed one, since
// forging any signature on the way is enough to impersonate. A classical
// algorithm anywhere makes it classical; a post-quantum verdict needs the
// whole chain in the CBOM.
func (r *pqcRun) certAuth(certs []*Component) AuthResult {
	if r.bySubject == nil {
		r.bySubject = map[string][]*Component{}
		for _, c := range r.c.Components {
			if c.AssetType == "certificate" && c.CertSubject != "" {
				r.bySubject[c.CertSubject] = append(r.bySubject[c.CertSubject], c)
			}
		}
	}
	var algs []*Component
	var incomplete error
	var names []string
	for _, leaf := range certs {
		names = append(names, leaf.Name)
		seen := map[*Component]bool{}
		cur := leaf
		for depth := 0; ; depth++ {
			seen[cur] = true
			var key *Component
			if m := r.c.Get(cur.CertKey); m != nil {
				key = r.c.Get(m.MaterialAlg)
			}
			if key == nil {
				return AuthResult{Verdict: "unknown", Algorithms: []string{}, Certificates: names, Reason: fmt.Sprintf("the key of %s is not recorded", clip(cur.Name, 80))}
			}
			algs = append(algs, key)
			if cur.CertSubject != "" && cur.CertSubject == cur.CertIssuer {
				break // self-signed: the trust anchor
			}
			if sig := r.c.Get(cur.CertSigAlg); sig != nil {
				algs = append(algs, sig)
			} else if incomplete == nil {
				incomplete = fmt.Errorf("the signature algorithm of %s is not recorded", clip(cur.Name, 80))
			}
			issuers := r.bySubject[cur.CertIssuer]
			if cur.CertIssuer == "" || len(issuers) == 0 {
				if incomplete == nil {
					incomplete = fmt.Errorf("the certificate chain above %s is not recorded", clip(cur.Name, 80))
				}
				break
			}
			if len(issuers) > 1 || seen[issuers[0]] || depth+1 >= maxChain {
				if incomplete == nil {
					incomplete = fmt.Errorf("the certificate chain above %s cannot be followed", clip(cur.Name, 80))
				}
				break
			}
			cur = issuers[0]
		}
	}
	a := r.algAuth(algs, incomplete)
	a.Certificates = names
	return a
}

// lines returns a protocol's configuration lines, or, when none is
// configured, the defaults table its values come from.
func lines(p *Component) (*LineRange, string) {
	var lr *LineRange
	for _, o := range p.Occurrences {
		if o.Line <= 0 {
			continue
		}
		if lr == nil {
			lr = &LineRange{First: o.Line, Last: o.Line}
		}
		lr.First, lr.Last = min(lr.First, o.Line), max(lr.Last, o.Line)
	}
	if lr != nil {
		return lr, ""
	}
	return nil, p.Properties["cbom-netscan:fortios:defaults-table"]
}
